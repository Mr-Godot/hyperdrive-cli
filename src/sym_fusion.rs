//! Semantic role bucketing, import decoy folding, and 1-hop callee fusion for agent `hyp g`.
//!
//! For identifier and `A|B` symbol queries in agent mode, this pass:
//! 1. Classifies matched lines/files into `DEF > CALL > OTHER > IMPORT` without extra regexes,
//!    folding excess `IMPORT`-only decoy files (`"imports_omitted": K`) when real `DEF`/`CALL` hits
//!    exist and expanding starved `trunc: true` replies (up to 250 files) when imports saturate
//!    default `max_files`.
//! 2. When `1 <= DEF <= 2` and a short callable `DEF` body (`<= 12` lines) calls `1..=3` distinct
//!    helper identifiers, resolves their definitions via one `<1 ms` pipelined `op: "grep"` lookup
//!    and attaches `"callees"` + `"xref": "name-resolved"`.

use crate::client;
use crate::grep::{
    GrepOpts, Output, agent_line_number, micro_line, micro_source, reply_has_matches,
    wants_micro_context,
};
use crate::tier0::{REDACTED, is_secret_file};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

const AGENT_MAX_FILES: usize = 25;
const AGENT_TOKEN_BUDGET: u64 = 1_500;
const AGENT_LINE_CHARS: u64 = 160;
const EXPAND_LIMIT: u64 = 250;
const EXPAND_TOKEN_BUDGET: u64 = 8_000;
const MAX_EXPAND_PAGES: usize = 3;
const MIN_STARVATION_IMPORTS: usize = 3;
const MAX_QUERY_SYMBOLS: usize = 8;
const MAX_DEF_BODY_LINES: usize = 12;
const MAX_CALLEES: usize = 3;
const CALLEE_PROBE_LIMIT: u64 = 6;
const CALLEE_PROBE_PER_FILE: u64 = 2;
const CALLEE_RESULT_CAP: usize = 4;
const DECL_REFS_PROBE_LIMIT: u64 = 50;
const DECL_REFS_PROBE_PER_FILE: u64 = 3;
const DECL_REFS_SITE_CAP: usize = 4;
const DECL_REFS_MIN_SYM_LEN: usize = 5;
const XRAY_MAX_MATCHES: u64 = 5;
const XRAY_BYTE_BUDGET: usize = 1_500;
/// Minimum folded import decoys before single/dual X-Ray `[def]` replies trim decoy-only `# hm` rows.
const DECOY_HM_MIN_IMPORTS_OMITTED: usize = 20;
/// Hard speculative next-hop token budget (`280` tokens = `1,120` bytes at `4 B/tok`, Fable 4.2).
pub const NEXT_HOP_MAX_TOKENS: usize = 280;
const NEXT_HOP_MIN_DECAY_TOKENS: usize = 80;
const CALLSITE_DEF_MAX_MATCHES: u64 = 4;
const CALLSITE_DEF_RESULT_CAP: usize = 2;

const NOISE_CALLEES: &[&str] = &[
    // Keywords & control-flow forms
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
    // Stdlib / collection / error / string noise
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DefKind {
    Callable,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineRole {
    Def(DefKind),
    Call,
    CodeOther,
    Import,
    Comment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FileRole {
    Def = 0,
    Call = 1,
    Protected = 2,
    Other = 3,
    Comment = 4,
    Import = 5,
}

#[derive(Debug, Clone)]
struct QueryPlan {
    symbols: Vec<String>,
    insensitive: bool,
    decl_prefixed: bool,
}

#[derive(Debug, Clone)]
struct ClassifiedFile {
    tuple: Value,
    role: FileRole,
    def_lines: Vec<(u64, DefKind)>,
    match_count: u64,
    is_decoy_only: bool,
    all_matches_seen: bool,
}

/// Returns true when `HYP_NO_XREF=1|true` or `--no-xref` disables symbolic fusion.
pub fn xref_disabled(opts: &GrepOpts) -> bool {
    opts.no_xref
        || std::env::var_os("HYP_NO_XREF").is_some_and(|v| {
            let s = v.to_string_lossy();
            s == "1" || s.eq_ignore_ascii_case("true")
        })
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_query_symbol(raw: &str) -> bool {
    let b = raw.as_bytes();
    (2..=96).contains(&b.len())
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().any(u8::is_ascii_alphabetic)
        && b.iter().all(|&c| is_ident_byte(c))
}

fn strip_outer_group(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        let inner = if let Some(rest) = t.strip_prefix("(?:").and_then(|r| r.strip_suffix(')')) {
            rest
        } else if let Some(rest) = t.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
            rest
        } else {
            return t;
        };
        if has_balanced_parens(inner) {
            s = inner;
        } else {
            return t;
        }
    }
}

fn has_balanced_parens(s: &str) -> bool {
    let mut depth = 0i32;
    let mut escaped = false;
    for b in s.bytes() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            continue;
        }
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn strip_word_bounds(mut s: &str) -> &str {
    loop {
        let next = s
            .trim()
            .strip_prefix(r"\b")
            .unwrap_or(s.trim())
            .strip_suffix(r"\b")
            .unwrap_or(s.trim())
            .trim();
        if next.len() == s.trim().len() {
            return next;
        }
        s = next;
    }
}

fn split_top_level_pipes(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut in_class = false;
    let mut escaped = false;
    let mut start = 0usize;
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
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

fn strip_optional_regex_modifier(mut t: &str) -> &str {
    loop {
        let trimmed = t.trim_start();
        if let Some(rest) = trimmed.strip_prefix("(?:")
            && let Some(end) = rest.find(")?")
        {
            let inner = rest[..end].trim();
            let mod_word = inner.strip_suffix(r"\s+").unwrap_or(inner).trim();
            if mod_word
                .split('|')
                .all(|w| DECL_MODIFIERS.contains(&w.trim()))
            {
                t = rest[end + 2..].trim_start();
                continue;
            }
        }
        if let Some(idx) = trimmed.find(r"\s+") {
            let head = strip_outer_group(&trimmed[..idx]);
            if head.split('|').all(|w| DECL_MODIFIERS.contains(&w.trim())) {
                t = trimmed[idx + 3..].trim_start();
                continue;
            }
        }
        return trimmed;
    }
}

fn strip_decl_prefix(raw: &str) -> (&str, bool) {
    let t = strip_optional_regex_modifier(raw.trim());
    if let Some(idx) = t.find(r"\s+") {
        let head = &t[..idx];
        let rest = &t[idx + 3..];
        let head_inner = strip_outer_group(head);
        if head_inner
            .split('|')
            .all(|part| DECL_KEYWORDS.contains(&part.trim()))
        {
            return (rest.trim(), true);
        }
    }
    let mut cur = t;
    loop {
        let Some((word, rest)) = cur.split_once(char::is_whitespace) else {
            return (cur, false);
        };
        let w = word.trim();
        if DECL_MODIFIERS.contains(&w) || DECL_KEYWORDS.contains(&w) {
            cur = rest.trim_start();
            if DECL_KEYWORDS.contains(&w) {
                return (cur, true);
            }
        } else {
            return (cur, false);
        }
    }
}

fn extract_symbols_from_pattern(raw: &str) -> Option<(Vec<String>, bool)> {
    let mut s = strip_word_bounds(raw);
    s = strip_outer_group(s);
    s = strip_word_bounds(s);

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut all_decl = true;
    for branch in split_top_level_pipes(s) {
        let b = strip_word_bounds(strip_outer_group(strip_word_bounds(branch)));
        let (after_decl, had_decl) = strip_decl_prefix(b);
        all_decl &= had_decl;
        let inner = strip_word_bounds(strip_outer_group(strip_word_bounds(after_decl)));
        for piece in split_top_level_pipes(inner) {
            let sym = strip_word_bounds(strip_outer_group(strip_word_bounds(piece)));
            if !is_query_symbol(sym) {
                return None;
            }
            if seen.insert(sym.to_owned()) {
                out.push(sym.to_owned());
            }
            if out.len() > MAX_QUERY_SYMBOLS {
                return None;
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some((out, all_decl))
    }
}

fn build_query_plan(opts: &GrepOpts) -> Option<QueryPlan> {
    if xref_disabled(opts)
        || !opts.agent
        || opts.json
        || opts.output != Output::Matches
        || opts.invert
        || opts.files_without_match
        || opts.only_matching
        || opts.quiet
        || opts.offset.unwrap_or(0) != 0
    {
        return None;
    }

    let (symbols, decl_prefixed) = if !opts.branch_sources.is_empty() {
        collect_symbol_list(&opts.branch_sources)?
    } else if !opts.patterns.is_empty() {
        collect_symbol_list(&opts.patterns)?
    } else if let Some(p) = opts.pattern.as_deref()
        && !p.is_empty()
    {
        extract_symbols_from_pattern(p)?
    } else {
        return None;
    };

    let insensitive = match opts.case {
        "insensitive" => true,
        "sensitive" => false,
        _ => !symbols.iter().any(|s| s.chars().any(char::is_uppercase)),
    };
    Some(QueryPlan {
        symbols,
        insensitive,
        decl_prefixed,
    })
}

fn collect_symbol_list(items: &[String]) -> Option<(Vec<String>, bool)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut all_decl = true;
    for item in items {
        let (syms, had_decl) = extract_symbols_from_pattern(item)?;
        all_decl &= had_decl;
        for sym in syms {
            if seen.insert(sym.clone()) {
                out.push(sym);
            }
            if out.len() > MAX_QUERY_SYMBOLS {
                return None;
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some((out, all_decl))
    }
}

fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with("/*")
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
}

fn strip_inline_comment(trimmed: &str) -> &str {
    let b = trimmed.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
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
        if ch == b'"' {
            quote = Some(b'"');
            i += 1;
            continue;
        }
        if ch == b'\'' {
            // Do not mistake Rust lifetimes like `'a` or `'static` for char literals.
            let next_is_ident = b.get(i + 1).is_some_and(|&c| is_ident_byte(c));
            let has_close_char =
                b.get(i + 2) == Some(&b'\'') || (b.get(i + 1) == Some(&b'\\') && i + 3 < b.len());
            if has_close_char || !next_is_ident {
                quote = Some(b'\'');
            }
            i += 1;
            continue;
        }
        if ch == b'/' && (b.get(i + 1) == Some(&b'/') || b.get(i + 1) == Some(&b'*')) {
            return &trimmed[..i];
        }
        if ch == b'#' && i > 0 && b[i - 1].is_ascii_whitespace() {
            return &trimmed[..i];
        }
        i += 1;
    }
    trimmed
}

fn find_symbol_spans(text: &str, syms: &[String], insensitive: bool) -> Vec<(usize, usize)> {
    let hb = text.as_bytes();
    let mut spans = Vec::new();
    for sym in syms {
        let nb = sym.as_bytes();
        if nb.is_empty() || nb.len() > hb.len() {
            continue;
        }
        let mut i = 0usize;
        while i + nb.len() <= hb.len() {
            let left_ok = i == 0 || !is_ident_byte(hb[i - 1]);
            let right_ok = i + nb.len() == hb.len() || !is_ident_byte(hb[i + nb.len()]);
            if left_ok && right_ok {
                let slice = &hb[i..i + nb.len()];
                let matched = if insensitive {
                    slice.eq_ignore_ascii_case(nb)
                } else {
                    slice == nb
                };
                if matched {
                    spans.push((i, i + nb.len()));
                    i += nb.len();
                    continue;
                }
            }
            i += 1;
        }
    }
    spans.sort_unstable();
    spans
}

fn tokenize_modifier_prefix(before: &str) -> Option<&str> {
    // Strip Go method receiver `func (s *Server)` if trailing `)`.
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

fn classify_def_on_code(code: &str, spans: &[(usize, usize)]) -> Option<DefKind> {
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
                return Some(kind);
            }
        }

        // JS/TS const/let/var arrow or function assignment: `export const foo = async (...) =>`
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
                    return Some(DefKind::Callable);
                }
            }
        }

        // Const/static typed item: `pub const FOO: usize = ...`
        if after.starts_with(':') && !after.starts_with("::") {
            let mut toks = before.split_whitespace().collect::<Vec<_>>();
            if let Some(last) = toks.pop()
                && matches!(last, "const" | "static")
                && toks
                    .iter()
                    .all(|t| DECL_MODIFIERS.contains(t) || t.starts_with("pub("))
            {
                return Some(DefKind::Other);
            }
        }
    }
    None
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

fn contains_any_symbol_substr(code: &str, symbols: &[String], insensitive: bool) -> bool {
    if code.is_empty() {
        return false;
    }
    if insensitive {
        let lower = code.to_ascii_lowercase();
        symbols
            .iter()
            .any(|sym| lower.contains(&sym.to_ascii_lowercase()))
    } else {
        symbols.iter().any(|sym| code.contains(sym.as_str()))
    }
}

fn is_pascal_case_ident(sym: &str) -> bool {
    let b = sym.as_bytes();
    b.len() >= 2 && b[0].is_ascii_uppercase() && b[1..].iter().any(u8::is_ascii_lowercase)
}

fn is_pascal_struct_literal(code: &str, start: usize, end: usize) -> bool {
    let Some(sym) = code.get(start..end) else {
        return false;
    };
    if !is_pascal_case_ident(sym) {
        return false;
    }
    let before = code[..start].trim_end();
    if before.ends_with('+') || (before.ends_with(':') && !before.ends_with("::")) {
        return false;
    }
    let mut after = code[end..].trim_start();
    if let Some(rest) = after.strip_prefix("::<") {
        let mut depth = 1i32;
        let mut closed = None;
        for (idx, b) in rest.bytes().enumerate() {
            match b {
                b'<' => depth += 1,
                b'>' => {
                    depth -= 1;
                    if depth == 0 {
                        closed = Some(&rest[idx + 1..]);
                        break;
                    }
                }
                b';' | b'{' | b'}' => return false,
                _ => {}
            }
        }
        let Some(next) = closed else {
            return false;
        };
        after = next.trim_start();
    }
    after.starts_with('{')
}

/// Stateless check for multi-line Rust `use` continuation lists like
/// `EXT4_ROOT_INO, EXT4_SUPER_MAGIC, Ext4VolumeScan,` or `self, BrokerRequest,`.
/// Leaves single-identifier enum variants (`BtrfsBroker,`) and struct fields (`a: T,`) untouched.
fn is_multiline_import_code(code: &str) -> bool {
    let t = code.trim();
    if t.is_empty() {
        return false;
    }
    let ends_brace_semi = t.ends_with("};");
    let Some(body) = t.strip_suffix("};").or_else(|| t.strip_suffix(',')) else {
        return false;
    };
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b':' {
            if bytes.get(i + 1) == Some(&b':') {
                i += 2;
                continue;
            }
            return false;
        }
        if !matches!(
            b,
            b'a'..=b'z'
                | b'A'..=b'Z'
                | b'0'..=b'9'
                | b'_'
                | b','
                | b' '
                | b'\t'
                | b'*'
                | b'{'
                | b'}'
        ) {
            return false;
        }
        i += 1;
    }
    let mut items = 0usize;
    let mut has_alias = false;
    let mut starts_import_kw = false;
    for seg in body.split(',') {
        let item = seg.trim();
        if item.is_empty() {
            continue;
        }
        if items == 0
            && (item == "self"
                || item.starts_with("self::")
                || item.starts_with("crate::")
                || item.starts_with("super::"))
        {
            starts_import_kw = true;
        }
        let mut words = item.split_whitespace();
        let Some(_) = words.next() else {
            continue;
        };
        if let Some(w2) = words.next() {
            let Some(_) = words.next() else {
                return false;
            };
            if w2 != "as" || words.next().is_some() {
                return false;
            }
            has_alias = true;
        }
        items += 1;
    }
    items >= 2 || ends_brace_semi || has_alias || starts_import_kw
}

fn looks_like_single_import_item(raw: &str) -> bool {
    let trimmed = strip_inline_comment(raw.trim()).trim();
    let Some(item) = trimmed.strip_suffix(',').map(str::trim) else {
        return false;
    };
    if item.is_empty() {
        return false;
    }
    let bytes = item.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' {
            if bytes.get(i + 1) == Some(&b':') {
                i += 2;
                continue;
            }
            return false;
        }
        if !is_ident_byte(bytes[i]) {
            return false;
        }
        i += 1;
    }
    true
}

fn line_is_inside_import_block(lines: &[String], line_num: u64) -> bool {
    let idx = (line_num as usize).saturating_sub(1);
    if idx == 0 || idx >= lines.len() {
        return false;
    }
    let min_idx = idx.saturating_sub(25);
    let mut depth = 0i32;
    for i in (min_idx..idx).rev() {
        let code = strip_inline_comment(lines[i].trim()).trim();
        if code.is_empty() {
            continue;
        }
        for b in code.bytes().rev() {
            match b {
                b'}' => depth += 1,
                b'{' => depth -= 1,
                _ => {}
            }
        }
        if depth < 0 {
            return is_import_code(code)
                || code.starts_with("import {")
                || code.starts_with("export {");
        }
        if depth == 0 && code.ends_with(';') {
            return false;
        }
    }
    false
}

fn classify_line(raw: &str, plan: &QueryPlan) -> LineRole {
    let trimmed = raw.trim();
    if is_comment_line(trimmed) {
        return LineRole::Comment;
    }
    let code = strip_inline_comment(trimmed).trim_end();
    let spans = find_symbol_spans(code, &plan.symbols, plan.insensitive);
    if spans.is_empty() {
        // Distinguish a match that lives ONLY inside a trailing inline comment from a real code
        // substring match (e.g. `SpanCoreKind` or `invoke_spancore` when searching `spancore`).
        if contains_any_symbol_substr(code, &plan.symbols, plan.insensitive) {
            return LineRole::CodeOther;
        }
        return LineRole::Comment;
    }
    if let Some(kind) = classify_def_on_code(code, &spans) {
        return LineRole::Def(kind);
    }
    if is_import_code(code) || is_multiline_import_code(code) {
        return LineRole::Import;
    }
    if spans.iter().any(|&(start, end)| {
        is_call_after(&code[end..]) || is_pascal_struct_literal(code, start, end)
    }) {
        return LineRole::Call;
    }
    LineRole::CodeOther
}

fn classify_tuple(tuple: &Value, plan: &QueryPlan) -> Option<ClassifiedFile> {
    classify_tuple_with_base(tuple, plan, None)
}

fn classify_tuple_with_base(
    tuple: &Value,
    plan: &QueryPlan,
    base: Option<&Path>,
) -> Option<ClassifiedFile> {
    let parts = tuple.as_array().filter(|p| p.len() == 3)?;
    let rel = parts[0].as_str()?;
    let count = parts[1].as_u64().unwrap_or(0);
    let rows = parts[2].as_array()?;
    let filename = Path::new(rel)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel);
    if is_secret_file(filename) || rows.iter().any(|v| v.as_str() == Some(REDACTED)) {
        return Some(ClassifiedFile {
            tuple: tuple.clone(),
            role: FileRole::Protected,
            def_lines: Vec::new(),
            match_count: count,
            is_decoy_only: false,
            all_matches_seen: false,
        });
    }

    let mut has_def = false;
    let mut has_call = false;
    let mut has_code_other = false;
    let mut has_import = false;
    let mut has_comment = false;
    let mut seen_match_lines = 0u64;
    let mut def_lines = Vec::new();
    let mut cached_source: Option<Option<Vec<String>>> = None;

    for row in rows {
        let Some(entry) = row.as_str() else {
            continue;
        };
        let Some((line_num, true)) = agent_line_number(entry) else {
            continue;
        };
        seen_match_lines += 1;
        let text = entry.split_once(':').map_or("", |(_, t)| t);
        let mut role = classify_line(text, plan);
        if role == LineRole::CodeOther
            && looks_like_single_import_item(text)
            && let Some(base_dir) = base
        {
            let lines_opt = cached_source
                .get_or_insert_with(|| micro_source(base_dir, tuple).map(|(ls, _)| ls));
            if let Some(lines) = lines_opt.as_deref()
                && line_is_inside_import_block(lines, line_num)
            {
                role = LineRole::Import;
            }
        }
        match role {
            LineRole::Def(kind) => {
                has_def = true;
                def_lines.push((line_num, kind));
            }
            LineRole::Call => has_call = true,
            LineRole::CodeOther => has_code_other = true,
            LineRole::Import => has_import = true,
            LineRole::Comment => has_comment = true,
        }
    }

    let all_matches_seen = seen_match_lines >= count;
    let role = if has_def {
        FileRole::Def
    } else if has_call {
        FileRole::Call
    } else if has_code_other {
        FileRole::Other
    } else if has_import && all_matches_seen {
        FileRole::Import
    } else if has_comment && all_matches_seen {
        FileRole::Comment
    } else {
        FileRole::Other
    };

    Some(ClassifiedFile {
        tuple: tuple.clone(),
        role,
        def_lines,
        match_count: count,
        is_decoy_only: all_matches_seen && !has_def && !has_call && !has_code_other,
        all_matches_seen,
    })
}

fn reply_base(reply: &Value, scope: &Path) -> PathBuf {
    if let Some(b) = reply["b"].as_str() {
        return client::strip_verbatim_prefix(PathBuf::from(b));
    }
    if scope.is_file() {
        scope.parent().unwrap_or(scope).to_path_buf()
    } else {
        scope.to_path_buf()
    }
}

fn serialized_agent_size(reply: &Value) -> usize {
    let mut copy = reply.clone();
    if let Some(obj) = copy.as_object_mut() {
        obj.remove("id");
        obj.remove("ok");
    }
    serde_json::to_string(&copy).map_or(usize::MAX, |s| s.len())
}

fn normalize_rel_dir(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_owned();
    }
    while s.ends_with('/') {
        s.pop();
    }
    if s == "." {
        s.clear();
    }
    s
}

fn parent_rel_dir(rel: &str) -> String {
    let norm = normalize_rel_dir(rel);
    match norm.rsplit_once('/') {
        Some((dir, _)) => normalize_rel_dir(dir),
        None => String::new(),
    }
}

fn tuple_has_context_or_grew(before: &Value, after: &Value) -> bool {
    let before_len = before
        .as_array()
        .and_then(|p| p.get(2))
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let Some(after_rows) = after
        .as_array()
        .and_then(|p| p.get(2))
        .and_then(Value::as_array)
    else {
        return false;
    };
    after_rows.len() > before_len
        || after_rows
            .iter()
            .filter_map(Value::as_str)
            .any(|row| matches!(agent_line_number(row), Some((_, false))))
}

fn should_trim_decoy_heatmap(hm: &Value, signal_dirs: &HashSet<String>) -> bool {
    let Some(rows) = hm.as_array() else {
        return false;
    };
    if rows.is_empty() {
        return false;
    }
    rows.iter().all(|row| {
        row.as_array()
            .and_then(|parts| parts.first())
            .and_then(Value::as_str)
            .is_some_and(|dir| !signal_dirs.contains(&normalize_rel_dir(dir)))
    })
}

fn maybe_trim_decoy_heatmap(
    rebuilt: &mut Value,
    ordered: &[ClassifiedFile],
    folded_decoys: usize,
    def_xray_expanded: bool,
    signal_dirs: &HashSet<String>,
) {
    if !def_xray_expanded || folded_decoys < DECOY_HM_MIN_IMPORTS_OMITTED {
        return;
    }
    let kept_defs = ordered.iter().filter(|f| f.role == FileRole::Def).count();
    if !(1..=2).contains(&kept_defs) {
        return;
    }
    if let Some(obj) = rebuilt.as_object_mut()
        && obj
            .get("hm")
            .is_some_and(|hm| should_trim_decoy_heatmap(hm, signal_dirs))
    {
        obj.remove("hm");
    }
}

fn maybe_expand_def_xray(
    opts: &GrepOpts,
    base: &Path,
    kept: &mut [ClassifiedFile],
    raw_m: u64,
    omitted_non_imports: usize,
) -> bool {
    if raw_m <= XRAY_MAX_MATCHES || !wants_micro_context(opts) {
        return false;
    }
    let def_indices: Vec<usize> = kept
        .iter()
        .enumerate()
        .filter(|(_, f)| f.role == FileRole::Def)
        .map(|(i, _)| i)
        .collect();
    if !(1..=2).contains(&def_indices.len()) {
        return false;
    }
    let non_import_indices: Vec<usize> = kept
        .iter()
        .enumerate()
        .filter(|(_, f)| {
            !matches!(
                f.role,
                FileRole::Import | FileRole::Comment | FileRole::Protected
            )
        })
        .map(|(i, _)| i)
        .collect();
    let non_import_m: u64 = non_import_indices
        .iter()
        .map(|&i| kept[i].match_count)
        .sum();

    // When all non-import hits fit in `1..=5`, expand every non-import tuple together.
    // Otherwise (e.g. `1` unique `[def]` surrounded by 60+ comment/caller decoys), expand ONLY
    // the `1..=2` `[def]` tuples so the full struct/trait/fn body ships on Turn 1!
    let target_indices: Vec<usize> =
        if omitted_non_imports == 0 && (1..=XRAY_MAX_MATCHES).contains(&non_import_m) {
            non_import_indices
        } else {
            let def_m: u64 = def_indices.iter().map(|&i| kept[i].match_count).sum();
            if !(1..=XRAY_MAX_MATCHES).contains(&def_m) {
                return false;
            }
            def_indices
        };
    let target_m: u64 = target_indices.iter().map(|&i| kept[i].match_count).sum();

    let tuples: Vec<Value> = target_indices
        .iter()
        .map(|&i| kept[i].tuple.clone())
        .collect();
    let mut tmp = json!({
        "b": base.to_string_lossy(),
        "m": target_m,
        "f": tuples,
    });
    let cap = opts.max_columns.unwrap_or(AGENT_LINE_CHARS) as usize;
    crate::xray_context::add_xray_context(&mut tmp, cap);
    let mut any_def_expanded = false;
    if let Some(expanded) = tmp["f"].as_array()
        && expanded.len() == target_indices.len()
    {
        for (dst_idx, new_tuple) in target_indices.into_iter().zip(expanded.iter()) {
            if kept[dst_idx].role == FileRole::Def
                && tuple_has_context_or_grew(&kept[dst_idx].tuple, new_tuple)
            {
                any_def_expanded = true;
            }
            kept[dst_idx].tuple = new_tuple.clone();
        }
    }
    any_def_expanded
}

fn common_dir_prefix(a: &Path, b: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for (ca, cb) in a.components().zip(b.components()) {
        if ca == cb {
            out.push(ca.as_os_str());
        } else {
            break;
        }
    }
    out
}

fn rebase_tuple_rel(tuple: &mut Value, old_base: &Path, new_base: &Path) {
    if old_base == new_base {
        return;
    }
    let Some(parts) = tuple.as_array_mut() else {
        return;
    };
    let Some(rel) = parts.first().and_then(Value::as_str) else {
        return;
    };
    let abs = old_base.join(rel);
    if let Ok(stripped) = abs.strip_prefix(new_base) {
        let joined = stripped.to_string_lossy().replace('\\', "/");
        if !joined.is_empty() {
            parts[0] = Value::String(joined);
        }
    }
}

fn expand_starved_pages<F>(opts: &GrepOpts, scope: &Path, query_fn: &mut F) -> Option<(Value, u64)>
where
    F: FnMut(&GrepOpts) -> Result<Value, String>,
{
    let mut sub = opts.clone();
    sub.limit = Some(EXPAND_LIMIT);
    sub.token_budget = Some(EXPAND_TOKEN_BUDGET);
    sub.offset = None;
    sub.stats = false;

    let first = query_fn(&sub).ok()?;
    if !reply_has_matches(&first, true) {
        return None;
    }
    let mut total_us = first["us"].as_u64().unwrap_or(0);
    let mut merged = first;
    let mut merged_base = reply_base(&merged, scope);
    let mut seen_abs: HashSet<PathBuf> = merged["f"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| {
            t.as_array()
                .and_then(|p| p.first())
                .and_then(Value::as_str)
                .map(|rel| merged_base.join(rel))
        })
        .collect();
    let mut collected = merged["f"].as_array().map_or(0usize, Vec::len);
    let mut cursor = merged["next_offset"].as_u64().unwrap_or(collected as u64);
    let mut prev_req_offset = 0u64;

    for page_idx in 1..MAX_EXPAND_PAGES {
        if merged["trunc"] != true || collected >= EXPAND_LIMIT as usize {
            break;
        }
        // Page 1 (`offset == 0`) may promote definition/source files ahead of file order in
        // `report.rs:agent_fields`, shifting the budget cut by a small number of files when
        // `next_offset` is omitted in agent format. Overlap Page 2 slightly and deduplicate via
        // `seen_abs` so zero files are skipped across the page boundary.
        let overlap = if page_idx == 1 && merged.get("next_offset").is_none() && collected > 16 {
            (collected as u64 / 10).clamp(4, 24)
        } else {
            0
        };
        let req_offset = cursor.saturating_sub(overlap);
        if req_offset <= prev_req_offset {
            break;
        }
        prev_req_offset = req_offset;
        sub.offset = Some(req_offset);
        sub.limit = Some(
            EXPAND_LIMIT
                .saturating_sub(collected as u64)
                .saturating_add(overlap)
                .clamp(1, EXPAND_LIMIT),
        );
        let Ok(page) = query_fn(&sub) else {
            break;
        };
        total_us = total_us.saturating_add(page["us"].as_u64().unwrap_or(0));
        let Some(page_tuples) = page["f"].as_array().cloned() else {
            break;
        };
        let page_raw_len = page_tuples.len() as u64;
        if page_raw_len == 0 {
            break;
        }
        cursor = page["next_offset"]
            .as_u64()
            .unwrap_or(req_offset.saturating_add(page_raw_len));
        let page_base = reply_base(&page, scope);
        let mut fresh_tuples = Vec::with_capacity(page_tuples.len());
        for t in page_tuples {
            let Some(rel) = t.as_array().and_then(|p| p.first()).and_then(Value::as_str) else {
                continue;
            };
            if seen_abs.insert(page_base.join(rel)) {
                fresh_tuples.push(t);
            }
        }
        if fresh_tuples.is_empty() {
            break;
        }
        let new_base = if merged_base == page_base {
            merged_base.clone()
        } else {
            let common = common_dir_prefix(&merged_base, &page_base);
            if common.as_os_str().is_empty() {
                break;
            }
            common
        };
        if let Some(existing) = merged.get_mut("f").and_then(Value::as_array_mut) {
            if new_base != merged_base {
                for t in existing.iter_mut() {
                    rebase_tuple_rel(t, &merged_base, &new_base);
                }
                merged_base = new_base.clone();
            }
            for mut t in fresh_tuples {
                if page_base != merged_base {
                    rebase_tuple_rel(&mut t, &page_base, &merged_base);
                }
                existing.push(t);
            }
            collected = existing.len();
        }
        if let Some(obj) = merged.as_object_mut() {
            obj.insert(
                "b".into(),
                merged_base.to_string_lossy().into_owned().into(),
            );
            let page_m = page["m"].as_u64().unwrap_or(0);
            let cur_m = obj.get("m").and_then(Value::as_u64).unwrap_or(0);
            obj.insert("m".into(), cur_m.max(page_m).into());
            let page_tf = page["total_matching_files"]
                .as_u64()
                .or_else(|| page["total_files"].as_u64())
                .unwrap_or(0);
            let cur_tf = obj
                .get("total_matching_files")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            obj.insert("total_matching_files".into(), cur_tf.max(page_tf).into());
            if page["trunc"] == true {
                obj.insert("trunc".into(), true.into());
                if let Some(no) = page.get("next_offset") {
                    obj.insert("next_offset".into(), no.clone());
                } else {
                    obj.remove("next_offset");
                }
            } else {
                obj.remove("trunc");
                obj.remove("next_offset");
                obj.remove("hm");
            }
        }
    }
    Some((merged, total_us))
}

fn preserve_diagnostics(dst: &mut Map<String, Value>, src: &Value) {
    for key in [
        "rescued",
        "rescue_reason",
        "unmatched_branches",
        "hidden_branch_hits",
        "hint",
        "hidden_matches",
        "hidden_files",
    ] {
        if !dst.contains_key(key)
            && let Some(val) = src.get(key)
        {
            dst.insert(key.into(), val.clone());
        }
    }
}

/// Classifies agent hits into `DEF > CALL > OTHER > IMPORT`, unfolds starved import-saturated
/// queries (up to 250 files), folds excess `IMPORT`-only decoys into `"imports_omitted": K`,
/// and preserves `DEF` X-Ray expansion when decoy imports pushed total `m > 5`.
pub fn bucket_and_fold<F>(
    opts: &GrepOpts,
    scope: &Path,
    reply: &mut Value,
    mut query_fn: F,
) -> Result<(), String>
where
    F: FnMut(&GrepOpts) -> Result<Value, String>,
{
    let Some(plan) = build_query_plan(opts) else {
        return Ok(());
    };
    if !reply_has_matches(reply, true) {
        return Ok(());
    }
    let Some(primary_tuples) = reply["f"].as_array() else {
        return Ok(());
    };

    let primary_base = reply_base(reply, scope);
    let primary_files: Vec<ClassifiedFile> = primary_tuples
        .iter()
        .filter_map(|t| classify_tuple_with_base(t, &plan, Some(&primary_base)))
        .collect();
    let primary_decoys = primary_files
        .iter()
        .filter(|f| matches!(f.role, FileRole::Import | FileRole::Comment))
        .count();
    let primary_trunc = reply["trunc"] == true;
    let raw_m = reply["m"].as_u64().unwrap_or(0);
    let raw_total_files = reply["total_matching_files"]
        .as_u64()
        .or_else(|| reply["total_files"].as_u64())
        .unwrap_or(primary_files.len() as u64);
    let raw_us = reply["us"].as_u64().unwrap_or(0);

    let mut working = reply.clone();
    let mut expanded = false;
    let mut extra_us = 0u64;

    if opts.limit.is_none()
        && primary_trunc
        && primary_decoys >= MIN_STARVATION_IMPORTS
        && reply.get("rescued").is_none()
        && let Some((sub_reply, sub_us)) = expand_starved_pages(opts, scope, &mut query_fn)
    {
        extra_us = sub_us;
        working = sub_reply;
        expanded = true;
    }

    let working_base = reply_base(&working, scope);
    let working_tuples = working["f"].as_array().cloned().unwrap_or_default();
    let files: Vec<ClassifiedFile> = working_tuples
        .iter()
        .filter_map(|t| classify_tuple_with_base(t, &plan, Some(&working_base)))
        .collect();
    if files.is_empty() {
        return Ok(());
    }

    let has_def_or_call = files
        .iter()
        .any(|f| matches!(f.role, FileRole::Def | FileRole::Call));
    let import_count = files.iter().filter(|f| f.role == FileRole::Import).count();
    let comment_count = files.iter().filter(|f| f.role == FileRole::Comment).count();
    let should_fold_imports = has_def_or_call && import_count > 2;
    let should_fold_comments = has_def_or_call && comment_count > 2;
    let should_fold = should_fold_imports || should_fold_comments;
    let def_file_count = files.iter().filter(|f| f.role == FileRole::Def).count();
    let needs_def_xray =
        raw_m > XRAY_MAX_MATCHES && wants_micro_context(opts) && (1..=2).contains(&def_file_count);
    let already_ordered = files.windows(2).all(|w| w[0].role <= w[1].role);

    if !expanded && !should_fold && already_ordered && !needs_def_xray {
        return Ok(());
    }

    let mut ordered: Vec<ClassifiedFile> = Vec::with_capacity(files.len());
    for target_role in [
        FileRole::Def,
        FileRole::Call,
        FileRole::Protected,
        FileRole::Other,
    ] {
        for f in &files {
            if f.role == target_role {
                ordered.push(f.clone());
            }
        }
    }

    let mut folded_comments = 0usize;
    let mut comment_iter = files
        .iter()
        .filter(|f| f.role == FileRole::Comment)
        .cloned();
    if should_fold_comments {
        if let Some(sample) = comment_iter.next() {
            ordered.push(sample);
            folded_comments = comment_count.saturating_sub(1);
        }
    } else {
        ordered.extend(comment_iter);
    }

    let mut folded_imports = 0usize;
    let mut import_iter = files.iter().filter(|f| f.role == FileRole::Import).cloned();
    if should_fold_imports {
        if let Some(sample) = import_iter.next() {
            ordered.push(sample);
            folded_imports = import_count.saturating_sub(1);
        }
    } else {
        ordered.extend(import_iter);
    }

    let max_slots = opts.limit.unwrap_or(AGENT_MAX_FILES as u64) as usize;
    let mut omitted_non_decoys = 0usize;
    let mut omitted_defs = 0usize;
    while ordered.len() > max_slots && ordered.len() > 1 {
        if let Some(dropped) = ordered.pop() {
            match dropped.role {
                FileRole::Import => folded_imports += 1,
                FileRole::Comment => folded_comments += 1,
                FileRole::Def => {
                    omitted_defs += 1;
                    omitted_non_decoys += 1;
                }
                _ => omitted_non_decoys += 1,
            }
        }
    }

    let base = reply_base(&working, scope);
    let working_trunc = working["trunc"] == true;
    let final_m = raw_m.max(working["m"].as_u64().unwrap_or(0));
    let final_total_files = raw_total_files
        .max(
            working["total_matching_files"]
                .as_u64()
                .or_else(|| working["total_files"].as_u64())
                .unwrap_or(0),
        )
        .max(ordered.len() as u64);

    let def_xray_expanded =
        maybe_expand_def_xray(opts, &base, &mut ordered, final_m, omitted_non_decoys);
    let signal_dirs: HashSet<String> = files
        .iter()
        .filter(|f| !f.is_decoy_only)
        .filter_map(|f| {
            f.tuple
                .as_array()
                .and_then(|p| p.first())
                .and_then(Value::as_str)
                .map(parent_rel_dir)
        })
        .collect();

    let budget_bytes = (opts.token_budget.unwrap_or(AGENT_TOKEN_BUDGET) * 4) as usize;
    let mut rebuilt = working.clone();
    {
        let Some(obj) = rebuilt.as_object_mut() else {
            return Ok(());
        };
        obj.insert("m".into(), final_m.into());
        obj.insert("total_matching_files".into(), final_total_files.into());
        obj.insert("us".into(), raw_us.saturating_add(extra_us).into());
        if expanded {
            preserve_diagnostics(obj, reply);
        }
    }
    maybe_trim_decoy_heatmap(
        &mut rebuilt,
        &ordered,
        folded_imports.saturating_add(folded_comments),
        def_xray_expanded,
        &signal_dirs,
    );

    let all_non_def_lines_seen = files
        .iter()
        .all(|f| f.role == FileRole::Def || f.all_matches_seen);

    loop {
        let exhaustive_defs = !working_trunc
            && files.len() as u64 >= final_total_files
            && all_non_def_lines_seen
            && omitted_defs == 0
            && def_file_count > 0
            && (folded_imports > 0 || folded_comments > 0 || expanded || primary_trunc);
        if let Some(obj) = rebuilt.as_object_mut() {
            obj.insert(
                "f".into(),
                Value::Array(ordered.iter().map(|f| f.tuple.clone()).collect()),
            );
            if folded_imports > 0 {
                obj.insert("imports_omitted".into(), (folded_imports as u64).into());
            } else {
                obj.remove("imports_omitted");
            }
            if folded_comments > 0 {
                obj.insert("comments_omitted".into(), (folded_comments as u64).into());
            } else {
                obj.remove("comments_omitted");
            }
            if exhaustive_defs {
                obj.insert("definitions".into(), (def_file_count as u64).into());
            } else {
                obj.remove("definitions");
            }
            if !working_trunc && omitted_non_decoys == 0 {
                obj.remove("trunc");
                obj.remove("next_offset");
                obj.remove("hm");
            }
        }
        if serialized_agent_size(&rebuilt) <= budget_bytes || ordered.len() <= 1 {
            break;
        }
        if let Some(dropped) = ordered.pop() {
            match dropped.role {
                FileRole::Import => folded_imports += 1,
                FileRole::Comment => folded_comments += 1,
                FileRole::Def => {
                    omitted_defs += 1;
                    omitted_non_decoys += 1;
                }
                _ => omitted_non_decoys += 1,
            }
        }
    }
    maybe_trim_decoy_heatmap(
        &mut rebuilt,
        &ordered,
        folded_imports.saturating_add(folded_comments),
        def_xray_expanded,
        &signal_dirs,
    );

    *reply = rebuilt;
    Ok(())
}

fn scan_python_body(lines: &[String], def_idx: usize) -> Option<(usize, usize)> {
    // Wait up to 4 lines for the signature's closing `:`
    let mut header_end = None;
    for (idx, line) in lines
        .iter()
        .enumerate()
        .skip(def_idx)
        .take(4.min(lines.len().saturating_sub(def_idx)))
    {
        let code = strip_inline_comment(line).trim_end();
        if code.ends_with(':') {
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
        .take(MAX_DEF_BODY_LINES)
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
    if end_idx - def_idx + 1 > MAX_DEF_BODY_LINES {
        return None;
    }
    Some((h_idx, end_idx))
}

fn extract_callable_body_slice(lines: &[String], def_idx: usize) -> Option<String> {
    let first = lines.get(def_idx)?.trim_start();
    if first.starts_with("def ") || first.starts_with("async def ") {
        let (h_idx, end_idx) = scan_python_body(lines, def_idx)?;
        if end_idx <= h_idx {
            return None;
        }
        return Some(lines[h_idx + 1..=end_idx].join("\n"));
    }

    let max_end = (def_idx + MAX_DEF_BODY_LINES).min(lines.len());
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
            if ch == b'"' {
                quote = Some(b'"');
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
                    return Some(out);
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

fn extract_callees_from_body(body: &str, self_syms: &[String], insensitive: bool) -> Vec<String> {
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
            // Skip Rust attributes `#[...]` and Python comments `# ...`.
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
        if ch == b'"' {
            quote = Some(b'"');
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
            // Skip Rust macro invocations like `println!(` or `vec![`.
            if b.get(j) == Some(&b'!') {
                i = j + 1;
                continue;
            }
            if let Some(after_ident) = body.get(j..)
                && is_call_after(after_ident)
                && !after_ident.trim_start().starts_with("!(")
            {
                let is_self = self_syms.iter().any(|s| {
                    if insensitive {
                        s.eq_ignore_ascii_case(ident)
                    } else {
                        s == ident
                    }
                });
                if ident.len() >= 3
                    && !is_self
                    && !NOISE_CALLEES.contains(&ident)
                    && seen.insert(ident.to_owned())
                {
                    callees.push(ident.to_owned());
                }
            }
            continue;
        }
        i += 1;
    }
    callees
}

fn format_rel_path(base: &Path, sub_base: &Path, sub_rel: &str) -> String {
    let abs = sub_base.join(sub_rel);
    if let Ok(rel) = abs.strip_prefix(base)
        && !rel.as_os_str().is_empty()
    {
        return rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
    }
    abs.to_string_lossy().into_owned()
}

/// Computes the speculative next-hop byte budget under Fable 4.2's `p_hit > c*(1+tau)/C_turn`
/// decay guard: hard-capped at `NEXT_HOP_MAX_TOKENS` (`280` tok = `1,120` B), decaying smoothly
/// with `session_depth` (`HYP_SESSION_DEPTH`) down to `80` tok, or disabled at `Some(0)`.
pub fn next_hop_budget_bytes(session_depth: usize, override_tokens: Option<usize>) -> usize {
    if override_tokens == Some(0) {
        return 0;
    }
    let base = override_tokens.map_or(NEXT_HOP_MAX_TOKENS, |t| t.min(NEXT_HOP_MAX_TOKENS));
    let tokens = if session_depth == 0 {
        base
    } else {
        let decayed = (base.saturating_mul(8)) / (8usize.saturating_add(session_depth));
        decayed.max(NEXT_HOP_MIN_DECAY_TOKENS.min(base))
    };
    tokens.saturating_mul(4)
}

/// Fable 4.2 break-even hit probability for inlining `inline_tokens` with `remaining_turns` left
/// at an active turn prefix of `turn_context_tokens`: `c * (1 + tau) / C_turn`.
#[allow(dead_code)]
pub fn next_hop_break_even_p_hit(
    inline_tokens: usize,
    remaining_turns: usize,
    turn_context_tokens: usize,
) -> f64 {
    let denom = turn_context_tokens.max(1) as f64;
    (inline_tokens as f64) * (1.0 + remaining_turns as f64) / denom
}

fn env_next_hop_budget_bytes() -> usize {
    let override_tokens = std::env::var("HYP_NEXT_HOP_BUDGET")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok());
    let depth = std::env::var("HYP_SESSION_DEPTH")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    next_hop_budget_bytes(depth, override_tokens)
}

fn next_hop_entries_bytes(summary: Option<&str>, entries: &[Value]) -> usize {
    let mut bytes = 24usize;
    if let Some(s) = summary {
        bytes += s.len() + 2;
    }
    for e in entries {
        if let Some(arr) = e.as_array()
            && arr.len() >= 3
        {
            let p_len = arr[0].as_str().map_or(0, str::len);
            let c_len = arr[2].as_str().map_or(0, str::len);
            bytes += p_len + c_len + 12;
        } else {
            bytes += e.to_string().len() + 4;
        }
    }
    bytes
}

fn existing_next_hop_bytes(reply: &Value) -> usize {
    let mut bytes = 0usize;
    if let Some(arr) = reply.get("callees").and_then(Value::as_array)
        && !arr.is_empty()
    {
        bytes += next_hop_entries_bytes(None, arr);
    }
    let refs_sum = reply.get("refs_summary").and_then(Value::as_str);
    let refs_arr = reply
        .get("refs")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if refs_sum.is_some() || !refs_arr.is_empty() {
        bytes += next_hop_entries_bytes(refs_sum, refs_arr);
    }
    if let Some(arr) = reply.get("inline_defs").and_then(Value::as_array)
        && !arr.is_empty()
    {
        bytes += next_hop_entries_bytes(None, arr);
    }
    bytes
}

/// When an agent query matches `1..=2` definitions and a short (`<= 12`-line) callable `DEF`
/// body invokes `1..=3` distinct helpers, resolves their definitions via one pipelined `op: "grep"`
/// call and appends `"callees"` + `"xref": "name-resolved"`.
pub fn fuse_callees<F>(
    opts: &GrepOpts,
    scope: &Path,
    reply: &mut Value,
    mut query_fn: F,
) -> Result<(), String>
where
    F: FnMut(&GrepOpts) -> Result<Value, String>,
{
    let cap_bytes = env_next_hop_budget_bytes();
    if cap_bytes == 0 {
        return Ok(());
    }
    let Some(plan) = build_query_plan(opts) else {
        return Ok(());
    };
    if !reply_has_matches(reply, true) {
        return Ok(());
    }
    let Some(tuples) = reply["f"].as_array() else {
        return Ok(());
    };

    let base = reply_base(reply, scope);
    let mut classified = Vec::with_capacity(tuples.len());
    let mut def_count = 0usize;
    let mut callable_targets: Vec<(usize, u64)> = Vec::new();

    for tuple in tuples {
        if let Some(cf) = classify_tuple(tuple, &plan) {
            def_count += cf.def_lines.len();
            let idx = classified.len();
            for &(line_num, kind) in &cf.def_lines {
                if kind == DefKind::Callable {
                    callable_targets.push((idx, line_num));
                }
            }
            classified.push(cf);
        }
    }

    if !(1..=2).contains(&def_count) || callable_targets.is_empty() {
        return Ok(());
    }

    let mut callees: Vec<String> = Vec::new();
    let mut seen_callees = HashSet::new();
    for (cf_idx, def_line) in callable_targets {
        let Some((lines, _)) = micro_source(&base, &classified[cf_idx].tuple) else {
            continue;
        };
        let Some(def_idx) = usize::try_from(def_line)
            .ok()
            .and_then(|n| n.checked_sub(1))
        else {
            continue;
        };
        let Some(body) = extract_callable_body_slice(&lines, def_idx) else {
            continue;
        };
        for c in extract_callees_from_body(&body, &plan.symbols, plan.insensitive) {
            if seen_callees.insert(c.clone()) {
                callees.push(c);
                if callees.len() > MAX_CALLEES {
                    return Ok(());
                }
            }
        }
    }

    if callees.is_empty() || callees.len() > MAX_CALLEES {
        return Ok(());
    }

    let joined = callees.join("|");
    let def_regex = format!(
        r"\b(?:fn|def|func|function|class|struct|trait|enum|interface|type)\s+(?:{joined})\b"
    );
    let mut sub = opts.clone();
    sub.pattern = Some(def_regex);
    sub.patterns.clear();
    sub.auto_regex_literals.clear();
    sub.branch_sources.clear();
    sub.mode = "regex";
    sub.case = "sensitive";
    sub.explicit_mode = true;
    sub.output = Output::Matches;
    sub.limit = Some(CALLEE_PROBE_LIMIT);
    sub.per_file = Some(CALLEE_PROBE_PER_FILE);
    sub.token_budget = Some(AGENT_TOKEN_BUDGET);
    sub.context = None;
    sub.before_context = None;
    sub.after_context = None;
    sub.name_is.clear();
    sub.offset = None;
    sub.stats = false;

    let Ok(sub_reply) = query_fn(&sub) else {
        return Ok(());
    };
    let sub_us = sub_reply["us"].as_u64().unwrap_or(0);
    if !reply_has_matches(&sub_reply, true) {
        return Ok(());
    }

    let sub_base = reply_base(&sub_reply, scope);
    let cap = opts.max_columns.unwrap_or(AGENT_LINE_CHARS) as usize;
    let mut seen_hits: HashSet<(String, u64)> = HashSet::new();
    let mut resolved: Vec<Value> = Vec::new();

    for tuple in sub_reply["f"].as_array().into_iter().flatten() {
        let Some(parts) = tuple.as_array().filter(|p| p.len() == 3) else {
            continue;
        };
        let Some(sub_rel) = parts[0].as_str() else {
            continue;
        };
        let filename = Path::new(sub_rel)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(sub_rel);
        let Some(rows) = parts[2].as_array() else {
            continue;
        };
        if is_secret_file(filename) || rows.iter().any(|v| v.as_str() == Some(REDACTED)) {
            continue;
        }
        let rel_path = format_rel_path(&base, &sub_base, sub_rel);
        for row in rows {
            let Some(entry) = row.as_str() else {
                continue;
            };
            let Some((line_num, true)) = agent_line_number(entry) else {
                continue;
            };
            let sig_raw = entry.split_once(':').map_or("", |(_, t)| t);
            if is_comment_line(sig_raw.trim()) {
                continue;
            }
            if seen_hits.insert((rel_path.clone(), line_num)) {
                resolved.push(json!([rel_path, line_num, micro_line(sig_raw, cap)]));
                if resolved.len() >= CALLEE_RESULT_CAP {
                    break;
                }
            }
        }
        if resolved.len() >= CALLEE_RESULT_CAP {
            break;
        }
    }

    let remaining_bytes = cap_bytes.saturating_sub(existing_next_hop_bytes(reply));
    while !resolved.is_empty() && next_hop_entries_bytes(None, &resolved) > remaining_bytes {
        resolved.pop();
    }

    if let Some(obj) = reply.as_object_mut()
        && !resolved.is_empty()
    {
        let prev_us = obj.get("us").and_then(Value::as_u64).unwrap_or(0);
        obj.insert("us".into(), prev_us.saturating_add(sub_us).into());
        obj.insert("callees".into(), Value::Array(resolved));
        obj.insert("xref".into(), "name-resolved".into());
    }
    Ok(())
}

/// Extracts a single non-noise target symbol from a callsite-shaped pattern (`foo_bar(`,
/// `Type::method`, `self.method(`, or a bare single identifier) for the `callsite_def` rule.
fn extract_callsite_symbol(opts: &GrepOpts) -> Option<(String, bool)> {
    if xref_disabled(opts)
        || !opts.agent
        || opts.output != Output::Matches
        || opts.invert
        || opts.files_without_match
        || opts.only_matching
        || opts.line_regexp
        || !opts.patterns.is_empty()
    {
        return None;
    }
    if let Some(plan) = build_query_plan(opts) {
        if !plan.decl_prefixed && plan.symbols.len() == 1 {
            let sym = plan.symbols[0].clone();
            if sym.len() >= DECL_REFS_MIN_SYM_LEN && !NOISE_CALLEES.contains(&sym.as_str()) {
                return Some((sym, plan.insensitive));
            }
        }
        return None;
    }
    let raw = opts.pattern.as_deref()?.trim();
    if raw.is_empty() || raw.contains('|') || raw.contains(char::is_whitespace) {
        return None;
    }
    let stripped = raw
        .trim_end_matches("()")
        .trim_end_matches('(')
        .trim_end_matches(r"\(");
    let leaf = stripped
        .rsplit("::")
        .next()
        .unwrap_or(stripped)
        .rsplit('.')
        .next()
        .unwrap_or(stripped);
    let sym = strip_word_bounds(leaf);
    if sym.len() < DECL_REFS_MIN_SYM_LEN
        || !is_query_symbol(sym)
        || NOISE_CALLEES.contains(&sym)
        || DECL_KEYWORDS.contains(&sym)
    {
        return None;
    }
    let insensitive = match opts.case {
        "insensitive" => true,
        "sensitive" => false,
        _ => !crate::tier0::has_uppercase(raw, opts.mode == "regex"),
    };
    Some((sym.to_owned(), insensitive))
}

/// Rule 2 (`callsite_def` next-hop inliner): when a cheap (`m <= 4`) callsite query finds `>= 1`
/// call site and `0` definitions in `reply["f"]`, resolves `1..=2` concrete definitions over the
/// open helper socket and attaches `"inline_rule": "callsite_def"` + `"inline_defs"` strictly
/// within `remaining_bytes` (`<= 280` tok combined), never mutating primary `m` or `f`.
fn fuse_callsite_def<F>(
    opts: &GrepOpts,
    scope: &Path,
    reply: &mut Value,
    remaining_bytes: usize,
    mut query_fn: F,
) -> Result<(), String>
where
    F: FnMut(&GrepOpts) -> Result<Value, String>,
{
    if remaining_bytes < 64 || !reply_has_matches(reply, true) {
        return Ok(());
    }
    let primary_m = reply["m"].as_u64().unwrap_or(0);
    let Some(tuples) = reply["f"].as_array() else {
        return Ok(());
    };
    if primary_m == 0 || primary_m > CALLSITE_DEF_MAX_MATCHES || tuples.len() > 3 {
        return Ok(());
    }
    let Some((sym, insensitive)) = extract_callsite_symbol(opts) else {
        return Ok(());
    };
    let plan = QueryPlan {
        symbols: vec![sym.clone()],
        insensitive,
        decl_prefixed: false,
    };
    let base = reply_base(reply, scope);
    let mut existing_locs: HashSet<(PathBuf, u64)> = HashSet::new();
    let mut has_call = false;
    for tuple in tuples {
        let Some(cf) = classify_tuple(tuple, &plan) else {
            continue;
        };
        if !cf.def_lines.is_empty() {
            // Definition is already in primary results: no speculative hop needed.
            return Ok(());
        }
        if cf.role == FileRole::Call {
            has_call = true;
        }
        if let Some(parts) = tuple.as_array().filter(|p| p.len() == 3)
            && let Some(rel) = parts[0].as_str()
            && let Some(rows) = parts[2].as_array()
        {
            let full = base.join(rel);
            for row in rows {
                if let Some(s) = row.as_str()
                    && let Some((ln, true)) = agent_line_number(s)
                {
                    existing_locs.insert((full.clone(), ln));
                }
            }
        }
    }
    if !has_call {
        return Ok(());
    }

    let def_regex =
        format!(r"\b(?:fn|def|func|function|class|struct|trait|enum|interface|type)\s+{sym}\b");
    let mut sub = opts.clone();
    sub.pattern = Some(def_regex);
    sub.patterns.clear();
    sub.auto_regex_literals.clear();
    sub.branch_sources.clear();
    sub.mode = "regex";
    sub.case = if insensitive {
        "insensitive"
    } else {
        "sensitive"
    };
    sub.explicit_mode = true;
    sub.output = Output::Matches;
    sub.limit = Some(CALLEE_PROBE_LIMIT);
    sub.per_file = Some(CALLEE_PROBE_PER_FILE);
    sub.token_budget = Some(AGENT_TOKEN_BUDGET);
    sub.context = None;
    sub.before_context = None;
    sub.after_context = None;
    sub.name_is.clear();
    sub.offset = None;
    sub.stats = false;

    let Ok(sub_reply) = query_fn(&sub) else {
        return Ok(());
    };
    let sub_us = sub_reply["us"].as_u64().unwrap_or(0);
    if !reply_has_matches(&sub_reply, true) {
        return Ok(());
    }
    let sub_base = reply_base(&sub_reply, scope);
    let cap = (opts.max_columns.unwrap_or(AGENT_LINE_CHARS) as usize).min(120);
    let mut seen_hits: HashSet<(String, u64)> = HashSet::new();
    let mut defs: Vec<Value> = Vec::new();

    for tuple in sub_reply["f"].as_array().into_iter().flatten() {
        let Some(parts) = tuple.as_array().filter(|p| p.len() == 3) else {
            continue;
        };
        let Some(sub_rel) = parts[0].as_str() else {
            continue;
        };
        let filename = Path::new(sub_rel)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(sub_rel);
        let Some(rows) = parts[2].as_array() else {
            continue;
        };
        if is_secret_file(filename) || rows.iter().any(|v| v.as_str() == Some(REDACTED)) {
            continue;
        }
        let full = sub_base.join(sub_rel);
        let rel_path = if let Ok(rel) = full.strip_prefix(&base)
            && !rel.as_os_str().is_empty()
        {
            rel.components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/")
        } else if let Ok(rel) = full.strip_prefix(scope)
            && !rel.as_os_str().is_empty()
        {
            rel.components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/")
        } else {
            format_rel_path(&base, &sub_base, sub_rel)
        };
        for row in rows {
            let Some(entry) = row.as_str() else {
                continue;
            };
            let Some((line_num, true)) = agent_line_number(entry) else {
                continue;
            };
            if existing_locs.contains(&(full.clone(), line_num)) {
                continue;
            }
            let sig_raw = entry.split_once(':').map_or("", |(_, t)| t);
            if is_comment_line(sig_raw.trim()) {
                continue;
            }
            if seen_hits.insert((rel_path.clone(), line_num)) {
                defs.push(json!([rel_path, line_num, micro_line(sig_raw, cap)]));
                if defs.len() >= CALLSITE_DEF_RESULT_CAP {
                    break;
                }
            }
        }
        if defs.len() >= CALLSITE_DEF_RESULT_CAP {
            break;
        }
    }

    while !defs.is_empty() && next_hop_entries_bytes(None, &defs) > remaining_bytes {
        defs.pop();
    }
    if defs.is_empty() {
        return Ok(());
    }

    let enforce_xray_budget = wants_micro_context(opts);
    let acct_overhead = reply
        .get(crate::epistemic_cert::INTERNAL_ACCT_KEY)
        .map_or(0, |v| v.to_string().len() + 10);
    let projected_cert = 115usize;
    let Some(obj) = reply.as_object_mut() else {
        return Ok(());
    };
    while !defs.is_empty() {
        obj.insert("inline_rule".into(), "callsite_def".into());
        obj.insert("inline_defs".into(), Value::Array(defs.clone()));
        if !enforce_xray_budget {
            break;
        }
        let projected = serialized_agent_size(&Value::Object(obj.clone()))
            .saturating_sub(acct_overhead)
            .saturating_add(projected_cert);
        if projected <= XRAY_BYTE_BUDGET {
            break;
        }
        defs.pop();
    }
    if defs.is_empty() {
        obj.remove("inline_defs");
        obj.remove("inline_rule");
        return Ok(());
    }
    let prev_us = obj.get("us").and_then(Value::as_u64).unwrap_or(0);
    obj.insert("us".into(), prev_us.saturating_add(sub_us).into());
    if !obj.contains_key("xref") {
        obj.insert("xref".into(), "name-resolved".into());
    }
    Ok(())
}

/// When an agent issues a declaration-prefixed single-symbol query (`fn X`, `pub struct X`,
/// `trait X`, etc.) and finds `1..=2` definitions, runs ONE pipelined whole-word lookup for `X`
/// over the open helper socket and attaches `"refs_summary": "N lines in M files"` plus up to `4`
/// top non-import call/usage sites (`"refs"`), collapsing `decl -> refs` into 1 turn.
pub fn fuse_decl_refs<F>(
    opts: &GrepOpts,
    scope: &Path,
    reply: &mut Value,
    mut query_fn: F,
) -> Result<(), String>
where
    F: FnMut(&GrepOpts) -> Result<Value, String>,
{
    let cap_bytes = env_next_hop_budget_bytes();
    if cap_bytes == 0 || xref_disabled(opts) {
        return Ok(());
    }
    let remaining_bytes = cap_bytes.saturating_sub(existing_next_hop_bytes(reply));
    let Some(plan) = build_query_plan(opts) else {
        return fuse_callsite_def(opts, scope, reply, remaining_bytes, query_fn);
    };
    if !plan.decl_prefixed || plan.symbols.len() != 1 {
        return fuse_callsite_def(opts, scope, reply, remaining_bytes, query_fn);
    }
    if remaining_bytes < 40 {
        return Ok(());
    }
    let sym = &plan.symbols[0];
    if sym.len() < DECL_REFS_MIN_SYM_LEN || !reply_has_matches(reply, true) {
        return Ok(());
    }
    let Some(tuples) = reply["f"].as_array() else {
        return Ok(());
    };
    let total_files = reply["total_matching_files"]
        .as_u64()
        .unwrap_or(tuples.len() as u64);
    if tuples.is_empty() || tuples.len() > 2 || total_files > 2 {
        return Ok(());
    }

    let base = reply_base(reply, scope);
    let mut def_count = 0usize;
    let mut primary_def_locs: HashSet<(PathBuf, u64)> = HashSet::new();
    let mut primary_file_defs: HashMap<PathBuf, u64> = HashMap::new();
    for tuple in tuples {
        let Some(cf) = classify_tuple(tuple, &plan) else {
            continue;
        };
        if cf.def_lines.is_empty() {
            continue;
        }
        let Some(rel) = tuple
            .as_array()
            .and_then(|p| p.first())
            .and_then(Value::as_str)
        else {
            continue;
        };
        let full = base.join(rel);
        for &(ln, _) in &cf.def_lines {
            primary_def_locs.insert((full.clone(), ln));
            *primary_file_defs.entry(full.clone()).or_insert(0) += 1;
            def_count += 1;
        }
    }
    if !(1..=2).contains(&def_count) {
        return Ok(());
    }

    let mut sub = opts.clone();
    sub.pattern = Some(sym.clone());
    sub.patterns.clear();
    sub.auto_regex_literals.clear();
    sub.branch_sources.clear();
    sub.mode = "symbol";
    sub.case = if plan.insensitive {
        "insensitive"
    } else {
        "sensitive"
    };
    sub.explicit_mode = true;
    sub.output = Output::Matches;
    sub.limit = Some(DECL_REFS_PROBE_LIMIT);
    sub.per_file = Some(DECL_REFS_PROBE_PER_FILE);
    sub.token_budget = Some(EXPAND_TOKEN_BUDGET);
    sub.context = None;
    sub.before_context = None;
    sub.after_context = None;
    sub.name_is.clear();
    sub.offset = None;
    sub.stats = false;

    let Ok(sub_reply) = query_fn(&sub) else {
        return Ok(());
    };
    let sub_us = sub_reply["us"].as_u64().unwrap_or(0);
    if !reply_has_matches(&sub_reply, true) {
        return Ok(());
    }

    let sub_base = reply_base(&sub_reply, scope);
    let sub_tuples = sub_reply["f"].as_array().cloned().unwrap_or_default();
    let sub_m = sub_reply["m"].as_u64().unwrap_or(0);
    let sub_files = sub_reply["total_matching_files"]
        .as_u64()
        .unwrap_or(sub_tuples.len() as u64);
    let sub_trunc = sub_reply["trunc"] == true;
    let primary_m = reply["m"].as_u64().unwrap_or(def_count as u64);
    let ref_lines = sub_m.saturating_sub(primary_m);
    if ref_lines == 0 {
        return Ok(());
    }

    let cap = (opts.max_columns.unwrap_or(AGENT_LINE_CHARS) as usize).min(110);
    let mut pure_def_files = 0u64;
    let mut seen_sites: HashSet<(String, u64)> = HashSet::new();
    // (priority: 0 = Call, 1 = CodeOther; is_same_file; rel_path, line, code)
    let mut candidates: Vec<(u8, bool, String, u64, String)> = Vec::new();
    let mut has_call_or_external = false;

    for tuple in &sub_tuples {
        let Some(parts) = tuple.as_array().filter(|p| p.len() == 3) else {
            continue;
        };
        let Some(sub_rel) = parts[0].as_str() else {
            continue;
        };
        let filename = Path::new(sub_rel)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(sub_rel);
        let Some(rows) = parts[2].as_array() else {
            continue;
        };
        if is_secret_file(filename) || rows.iter().any(|v| v.as_str() == Some(REDACTED)) {
            continue;
        }
        let full = sub_base.join(sub_rel);
        let match_count = parts[1].as_u64().unwrap_or(0);
        let def_in_file = primary_file_defs.get(&full).copied().unwrap_or(0);
        let is_same_file = def_in_file > 0;
        if is_same_file && match_count <= def_in_file {
            pure_def_files += 1;
            continue;
        }

        let rel_path = if let Ok(rel) = full.strip_prefix(&base)
            && !rel.as_os_str().is_empty()
        {
            rel.components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/")
        } else if let Ok(rel) = full.strip_prefix(scope)
            && !rel.as_os_str().is_empty()
        {
            rel.components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/")
        } else {
            format_rel_path(&base, &sub_base, sub_rel)
        };
        for row in rows {
            let Some(entry) = row.as_str() else {
                continue;
            };
            let Some((line_num, true)) = agent_line_number(entry) else {
                continue;
            };
            if primary_def_locs.contains(&(full.clone(), line_num)) {
                continue;
            }
            let raw_text = entry.split_once(':').map_or("", |(_, t)| t);
            let role = classify_line(raw_text, &plan);
            let prio = match role {
                LineRole::Call => 0u8,
                LineRole::CodeOther => 1u8,
                LineRole::Def(_) | LineRole::Import | LineRole::Comment => continue,
            };
            if prio == 0 || !is_same_file {
                has_call_or_external = true;
            }
            if seen_sites.insert((rel_path.clone(), line_num)) {
                candidates.push((
                    prio,
                    is_same_file,
                    rel_path.clone(),
                    line_num,
                    micro_line(raw_text, cap),
                ));
            }
        }
    }

    let ref_files = sub_files.saturating_sub(pure_def_files);
    if ref_files == 0 || (!has_call_or_external && candidates.is_empty()) {
        return Ok(());
    }
    if !has_call_or_external {
        return Ok(());
    }

    candidates.sort_by_key(|(prio, same_file, _, _, _)| (*prio, *same_file));
    let mut sites: Vec<Value> = candidates
        .into_iter()
        .take(DECL_REFS_SITE_CAP)
        .map(|(_, _, rel, ln, code)| json!([rel, ln, code]))
        .collect();

    let suffix = if sub_trunc { "+" } else { "" };
    let line_word = if ref_lines == 1 && suffix.is_empty() {
        "line"
    } else {
        "lines"
    };
    let file_word = if ref_files == 1 && suffix.is_empty() {
        "file"
    } else {
        "files"
    };
    let summary = format!("{ref_lines}{suffix} {line_word} in {ref_files}{suffix} {file_word}");

    // Always enforce Fable 4.2's hard speculative next-hop token budget (`<= 280` tok combined),
    // even when `-C` disables X-Ray auto-context.
    while !sites.is_empty() && next_hop_entries_bytes(Some(&summary), &sites) > remaining_bytes {
        sites.pop();
    }
    if next_hop_entries_bytes(Some(&summary), &sites) > remaining_bytes {
        return Ok(());
    }

    let enforce_xray_budget = wants_micro_context(opts);
    let acct_overhead = reply
        .get(crate::epistemic_cert::INTERNAL_ACCT_KEY)
        .map_or(0, |v| v.to_string().len() + 10);
    let projected_cert = 115usize;

    let Some(obj) = reply.as_object_mut() else {
        return Ok(());
    };
    let prev_us = obj.get("us").and_then(Value::as_u64).unwrap_or(0);
    obj.insert("us".into(), prev_us.saturating_add(sub_us).into());
    obj.insert("refs_summary".into(), summary.into());
    if !obj.contains_key("xref") {
        obj.insert("xref".into(), "name-resolved".into());
    }
    while !sites.is_empty() {
        obj.insert("refs".into(), Value::Array(sites.clone()));
        if !enforce_xray_budget {
            break;
        }
        let projected = serialized_agent_size(&Value::Object(obj.clone()))
            .saturating_sub(acct_overhead)
            .saturating_add(projected_cert);
        if projected <= XRAY_BYTE_BUDGET {
            break;
        }
        sites.pop();
    }
    if sites.is_empty() {
        obj.remove("refs");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_opts(pattern: &str) -> GrepOpts {
        GrepOpts {
            pattern: Some(pattern.to_owned()),
            mode: "literal",
            case: "smart",
            output: Output::Matches,
            agent: true,
            ..GrepOpts::default()
        }
    }

    #[test]
    fn extracts_single_and_alternation_symbols() {
        let p1 = build_query_plan(&test_opts("ShardLeaseCoordinator")).unwrap();
        assert_eq!(p1.symbols, vec!["ShardLeaseCoordinator"]);
        assert!(!p1.insensitive);
        assert!(!p1.decl_prefixed);

        let p2 =
            build_query_plan(&test_opts(r"\b(?:StateMachineSnapshot|RaftLogCompactor)\b")).unwrap();
        assert_eq!(p2.symbols, vec!["StateMachineSnapshot", "RaftLogCompactor"]);
        assert!(!p2.decl_prefixed);

        // Seam 3: top-level `|` split BEFORE `strip_decl_prefix` handles multi-branch decls!
        let p3 = build_query_plan(&test_opts(
            "pub trait StateMachineSnapshot|pub struct RaftLogCompactor",
        ))
        .unwrap();
        assert_eq!(p3.symbols, vec!["StateMachineSnapshot", "RaftLogCompactor"]);
        assert!(p3.decl_prefixed);

        let p4 = build_query_plan(&test_opts(
            r"(?:pub\s+)?trait\s+AlphaGate|(?:pub\s+)?struct\s+BetaStore",
        ))
        .unwrap();
        assert_eq!(p4.symbols, vec!["AlphaGate", "BetaStore"]);
        assert!(p4.decl_prefixed);

        let p5 =
            build_query_plan(&test_opts(r"\b(?:fn|struct)\s+(?:AlphaGate|BetaStore)\b")).unwrap();
        assert_eq!(p5.symbols, vec!["AlphaGate", "BetaStore"]);
        assert!(p5.decl_prefixed);

        let mut branched = test_opts("pub trait AlphaGate|pub struct BetaStore");
        branched.branch_sources = vec!["pub trait AlphaGate".into(), "pub struct BetaStore".into()];
        let p6 = build_query_plan(&branched).unwrap();
        assert_eq!(p6.symbols, vec!["AlphaGate", "BetaStore"]);
        assert!(p6.decl_prefixed);

        let p7 = build_query_plan(&test_opts("fn verify_epoch_digest")).unwrap();
        assert_eq!(p7.symbols, vec!["verify_epoch_digest"]);
        assert!(p7.decl_prefixed);

        let mut prose = test_opts("timeout error retrying");
        prose.mode = "regex";
        assert!(build_query_plan(&prose).is_none());
    }

    #[test]
    fn classifies_def_call_other_import_without_regexes() {
        let plan = build_query_plan(&test_opts("ShardLeaseCoordinator")).unwrap();
        assert_eq!(
            classify_line("pub struct ShardLeaseCoordinator {", &plan),
            LineRole::Def(DefKind::Other)
        );
        assert_eq!(
            classify_line("pub fn ShardLeaseCoordinator(x: u64) {", &plan),
            LineRole::Def(DefKind::Callable)
        );
        assert_eq!(
            classify_line("use crate::lease::ShardLeaseCoordinator;", &plan),
            LineRole::Import
        );
        assert_eq!(
            classify_line("let c = ShardLeaseCoordinator(42);", &plan),
            LineRole::Call
        );
        assert_eq!(
            classify_line("let c: ShardLeaseCoordinator;", &plan),
            LineRole::CodeOther
        );
        assert_eq!(
            classify_line("// see ShardLeaseCoordinator", &plan),
            LineRole::Comment
        );
        assert_eq!(
            classify_line("let s = \"http://x\"; // ShardLeaseCoordinator", &plan),
            LineRole::Comment
        );
    }

    #[test]
    fn extracts_short_def_callees_excluding_noise_and_macros() {
        let src = "\
pub fn reconcile_wal_checkpoint(epoch: u64) -> bool {
    let items = Vec::with_capacity(4);
    println!(\"checking {}\", epoch);
    if items.is_empty() && validate_epoch_quorum(epoch) {
        return true;
    }
    false
}
";
        let lines: Vec<String> = src.lines().map(str::to_owned).collect();
        let body = extract_callable_body_slice(&lines, 0).expect("body");
        let callees = extract_callees_from_body(&body, &["reconcile_wal_checkpoint".into()], false);
        assert_eq!(callees, vec!["validate_epoch_quorum"]);
    }

    #[test]
    fn skips_bodies_over_12_lines() {
        let mut src = String::from("pub fn big_fn() {\n");
        for _ in 0..12 {
            src.push_str("    validate_epoch_quorum(1);\n");
        }
        src.push_str("}\n");
        let lines: Vec<String> = src.lines().map(str::to_owned).collect();
        assert!(extract_callable_body_slice(&lines, 0).is_none());
    }

    #[test]
    fn next_hop_budget_enforces_280_tok_cap_depth_decay_and_break_even_law() {
        assert_eq!(next_hop_budget_bytes(0, None), 280 * 4);
        assert_eq!(next_hop_budget_bytes(0, Some(999)), 280 * 4);
        assert_eq!(next_hop_budget_bytes(0, Some(0)), 0);
        assert_eq!(next_hop_budget_bytes(8, None), 140 * 4);
        assert_eq!(next_hop_budget_bytes(40, None), 80 * 4);
        assert_eq!(next_hop_budget_bytes(40, Some(50)), 50 * 4);

        let p_early = next_hop_break_even_p_hit(280, 3, 13_000);
        let p_late = next_hop_break_even_p_hit(280, 50, 40_000);
        assert!(p_early < 0.10, "p_early={p_early}");
        assert!(p_late > 0.35, "p_late={p_late}");
    }

    #[test]
    fn callsite_symbol_extraction_handles_calls_and_qualified_methods() {
        assert_eq!(
            extract_callsite_symbol(&test_opts("verify_epoch_digest(")),
            Some(("verify_epoch_digest".into(), true))
        );
        assert_eq!(
            extract_callsite_symbol(&test_opts("ShardLeaseCoordinator::acquire_lease(")),
            Some(("acquire_lease".into(), false))
        );
        assert_eq!(
            extract_callsite_symbol(&test_opts("client.verify_quorum(")),
            Some(("verify_quorum".into(), true))
        );
        // Short / noise / alternation patterns do not trigger callsite_def.
        assert_eq!(extract_callsite_symbol(&test_opts("len(")), None);
        assert_eq!(extract_callsite_symbol(&test_opts("foo|bar")), None);
    }

    #[test]
    fn trims_decoy_only_hm_when_def_xray_expanded_and_imports_omitted_ge_20() {
        let dir = std::env::temp_dir().join(format!(
            "hd-sym-hm-trim-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let def_path = dir.join("crates/storage/src/lease_coordinator.rs");
        std::fs::create_dir_all(def_path.parent().unwrap()).unwrap();
        std::fs::write(
            &def_path,
            "//! Distributed lease.\n\npub struct ShardLeaseCoordinator {\n    pub epoch_id: u64,\n    pub fencing_token: u128,\n}\n",
        )
        .unwrap();

        let make_reply = |imports: usize, hm: Value, extra_defs: usize| -> Value {
            let mut tuples = Vec::new();
            tuples.push(json!([
                "crates/storage/src/lease_coordinator.rs",
                1,
                ["3:pub struct ShardLeaseCoordinator {"]
            ]));
            for d in 0..extra_defs {
                tuples.push(json!([
                    format!("crates/extra_{d}/src/def.rs"),
                    1,
                    ["1:pub struct ShardLeaseCoordinator {"]
                ]));
            }
            for i in 0..imports {
                tuples.push(json!([
                    format!("crates/merkle/src/mod_000/u_{i:03}.rs"),
                    1,
                    ["1:use crate::storage::ShardLeaseCoordinator;"]
                ]));
            }
            tuples.push(json!([
                "crates/transport/src/mod_000/c_000.py",
                1,
                ["1:// See ShardLeaseCoordinator for invariants."]
            ]));
            let total = tuples.len() as u64;
            json!({
                "b": dir.to_string_lossy(),
                "m": total,
                "total_matching_files": total,
                "trunc": true,
                "f": tuples,
                "hm": hm,
                "us": 100
            })
        };

        let decoy_hm = json!([
            ["crates/merkle/src/mod_000", 44, 22],
            ["crates/storage/src/mod_000", 44, 22],
            ["web/dashboard/src/mod_000", 44, 22]
        ]);
        let opts = test_opts("ShardLeaseCoordinator");

        // 1. 1 X-Ray expanded [def] + 25 imports (`imports_omitted=24 >= 20`) + decoy-only `hm` -> trimmed!
        let mut r_trim = make_reply(25, decoy_hm.clone(), 0);
        bucket_and_fold(&opts, &dir, &mut r_trim, |_| Err("unused".into())).unwrap();
        assert_eq!(r_trim["imports_omitted"], 24);
        assert!(
            r_trim.get("hm").is_none(),
            "decoy hm must be trimmed: {r_trim}"
        );
        let def_rows = r_trim["f"][0][2].as_array().unwrap();
        assert!(
            def_rows
                .iter()
                .any(|v| v.as_str().unwrap().contains("fencing_token")),
            "def must be X-Ray expanded: {def_rows:?}"
        );

        // 2. If any `hm` bucket is a real `[def]` (or signal) dir, preserve `hm`.
        let signal_hm = json!([
            ["crates/storage/src", 3, 2],
            ["crates/merkle/src/mod_000", 44, 22]
        ]);
        let mut r_sig = make_reply(25, signal_hm.clone(), 0);
        bucket_and_fold(&opts, &dir, &mut r_sig, |_| Err("unused".into())).unwrap();
        assert_eq!(r_sig["hm"], signal_hm);

        // 3. Below threshold (`imports_omitted == 14 < 20`): preserve `hm`.
        let mut r_few = make_reply(15, decoy_hm.clone(), 0);
        bucket_and_fold(&opts, &dir, &mut r_few, |_| Err("unused".into())).unwrap();
        assert_eq!(r_few["imports_omitted"], 14);
        assert_eq!(r_few["hm"], decoy_hm);

        // 4. Dual `[def]` files (`2` defs, both X-Ray expanded) + 25 imports + decoy `hm` -> trimmed!
        let def2_path = dir.join("crates/extra_0/src/def.rs");
        std::fs::create_dir_all(def2_path.parent().unwrap()).unwrap();
        std::fs::write(
            &def2_path,
            "pub struct ShardLeaseCoordinator {\n    pub alt_epoch: u64,\n}\n",
        )
        .unwrap();
        let mut r_two_defs = make_reply(25, decoy_hm.clone(), 1);
        bucket_and_fold(&opts, &dir, &mut r_two_defs, |_| Err("unused".into())).unwrap();
        assert!(
            r_two_defs.get("hm").is_none(),
            "2 expanded defs with >=20 imports_omitted should trim decoy hm: {r_two_defs}"
        );

        // 4b. More than 2 `[def]` files (`3` defs): preserve `hm`.
        let mut r_many_defs = make_reply(25, decoy_hm.clone(), 2);
        bucket_and_fold(&opts, &dir, &mut r_many_defs, |_| Err("unused".into())).unwrap();
        assert_eq!(r_many_defs["hm"], decoy_hm);

        // 4c. Real caller dir appearing in `hm` is preserved (not treated as decoy).
        let mut r_caller = make_reply(
            25,
            json!([
                ["crates/rpc/src", 5, 3],
                ["crates/merkle/src/mod_000", 44, 22]
            ]),
            0,
        );
        r_caller["f"].as_array_mut().unwrap().push(json!([
            "crates/rpc/src/handler.rs",
            1,
            ["10:let c = ShardLeaseCoordinator(42);"]
        ]));
        bucket_and_fold(&opts, &dir, &mut r_caller, |_| Err("unused".into())).unwrap();
        assert!(
            r_caller.get("hm").is_some(),
            "caller signal dir must preserve hm: {r_caller}"
        );

        // 5. Explicit `-C` disables auto X-Ray (`def_xray_expanded == false`): preserve `hm`.
        let mut opts_ctx = test_opts("ShardLeaseCoordinator");
        opts_ctx.context = Some(1);
        let mut r_ctx = make_reply(25, decoy_hm.clone(), 0);
        bucket_and_fold(&opts_ctx, &dir, &mut r_ctx, |_| Err("unused".into())).unwrap();
        assert_eq!(r_ctx["hm"], decoy_hm);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn folds_comment_only_decoys_and_stamps_exhaustive_definitions_count() {
        let dir = std::env::temp_dir().join(format!("hd-symfusion-defcert-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let def_path = dir.join("crates/storage/src/lease_coordinator.rs");
        std::fs::create_dir_all(def_path.parent().unwrap()).unwrap();
        std::fs::write(
            &def_path,
            "pub struct ShardLeaseCoordinator {\n    pub epoch_id: u64,\n    pub fencing_token: u128,\n}\n",
        )
        .unwrap();

        let mut tuples = Vec::new();
        for i in 0..63 {
            tuples.push(json!([
                format!("crates/transport/src/mod_000/unit_{i:05}.py"),
                1,
                ["1:// See crate::storage::ShardLeaseCoordinator for lease invariants."]
            ]));
        }
        for i in 0..157 {
            tuples.push(json!([
                format!("crates/merkle/src/mod_000/imp_{i:05}.rs"),
                1,
                ["1:use crate::storage::ShardLeaseCoordinator;"]
            ]));
        }
        tuples.push(json!([
            "crates/storage/src/lease_coordinator.rs",
            1,
            ["1:pub struct ShardLeaseCoordinator {"]
        ]));
        let total = tuples.len() as u64;
        let mut reply = json!({
            "b": dir.to_string_lossy(),
            "m": total,
            "total_matching_files": total,
            "us": 4,
            "f": tuples,
        });

        let opts = test_opts("ShardLeaseCoordinator");
        bucket_and_fold(&opts, &dir, &mut reply, |_| Err("unused".into())).unwrap();

        assert_eq!(reply["definitions"], 1, "{reply}");
        assert_eq!(reply["imports_omitted"], 156, "{reply}");
        assert_eq!(reply["comments_omitted"], 62, "{reply}");
        assert!(reply.get("trunc").is_none(), "{reply}");
        let kept = reply["f"].as_array().unwrap();
        assert_eq!(kept.len(), 3, "{reply}");
        assert_eq!(kept[0][0], "crates/storage/src/lease_coordinator.rs");

        // Partial/truncated scan must NEVER claim exhaustive `definitions`.
        let mut partial = json!({
            "b": dir.to_string_lossy(),
            "m": 500,
            "total_matching_files": 400,
            "trunc": true,
            "us": 4,
            "f": [
                ["crates/storage/src/lease_coordinator.rs", 1, ["1:pub struct ShardLeaseCoordinator {"]],
                ["crates/a.rs", 1, ["1:// ShardLeaseCoordinator"]],
                ["crates/b.rs", 1, ["1:// ShardLeaseCoordinator"]],
                ["crates/c.rs", 1, ["1:// ShardLeaseCoordinator"]],
            ],
        });
        bucket_and_fold(&opts, &dir, &mut partial, |_| Err("no expand".into())).unwrap();
        assert!(partial.get("definitions").is_none(), "{partial}");
        assert_eq!(partial["comments_omitted"], 2, "{partial}");

        // Non-word code substring matches (`SpanCoreKind`, `invoke_spancore`) must classify as
        // `CodeOther`, NEVER `Comment`!
        let mut ci_opts = test_opts("spancore");
        ci_opts.case = "insensitive";
        let ci_plan = build_query_plan(&ci_opts).unwrap();
        assert_eq!(
            classify_line("pub enum SpanCoreKind { Fast }", &ci_plan),
            LineRole::CodeOther
        );
        assert_eq!(
            classify_line("invoke_spancore(\"job_01\", 1);", &ci_plan),
            LineRole::CodeOther
        );
        assert_eq!(
            classify_line("let x = 1; // See spancore docs", &ci_plan),
            LineRole::Comment
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
