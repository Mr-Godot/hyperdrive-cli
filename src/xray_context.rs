//! AST-lite structural context slicing ("X-Ray") for compact agent `hyp g` replies.
//!
//! When an agent search returns `1..=5` matches with no explicit `-C`/`-A`/`-B` context, this
//! module replaces naive fixed-line windows with structural code slices across Rust, TS/JS,
//! Python, Go, and C/C++ (zero extra dependencies):
//!
//! 1. **Declaration Block Expansion:** A matched declaration (`struct`, `enum`, `trait`, `fn`,
//!    `impl`, `class`, `interface`, `type`, `def`, `func`, `export function`, `const ... = {`)
//!    expands forward to matching brace balance or Python dedent (capped at `<= 22` lines for
//!    `1..=2` matches, `<= 12` lines for `3..=5` matches, and `<= 1,500` total reply bytes).
//! 2. **Enclosing Function Header Pinning:** A matched line inside a function/method/type body
//!    (`indent > 0`) scans backward up to `80` lines to locate the nearest enclosing scope header
//!    and pins that 1-line signature above the `-1/+5` match window.
//!
//! All safety guards from `grep::micro_source` stay active: redacted/secret files, binaries,
//! files larger than `4 MiB`, and files modified since the search are never read or expanded.

use crate::client;
use crate::grep::{add_micro_context, agent_line_number, agent_payload, micro_line, micro_source};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Maximum match count that receives automatic X-Ray context.
pub const XRAY_MAX_MATCHES: u64 = 5;
/// Hard byte cap for the serialized agent reply (`agent_payload`).
pub const XRAY_MAX_BYTES: usize = 1_500;
/// Maximum lines scanned backward to locate an enclosing scope header.
const MAX_BACKWARD_SCAN: usize = 80;
/// Maximum lines looked back from an opening `{` or `)` to find the start of a multi-line header.
const MAX_HEADER_LOOKBACK: usize = 10;
/// Maximum lines looked ahead for a multi-line signature before `{` opens.
const MAX_HEADER_LOOKAHEAD: usize = 6;
/// Declaration line cap for `1..=2` total matches.
const DECL_CAP_FEW: usize = 22;
/// Declaration line cap for `3..=5` total matches.
const DECL_CAP_MANY: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lang {
    Rust,
    TsJs,
    Python,
    Go,
    CCpp,
    BraceGeneric,
    Plain,
}

impl Lang {
    pub(crate) fn from_rel_path(rel: &str) -> Self {
        let name = Path::new(rel)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(rel);
        let ext = name
            .rsplit_once('.')
            .filter(|(stem, _)| !stem.is_empty())
            .map(|(_, e)| e.to_ascii_lowercase());
        match ext.as_deref() {
            Some("rs") => Self::Rust,
            Some("ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "mts" | "cts") => Self::TsJs,
            Some("py" | "pyi") => Self::Python,
            Some("go") => Self::Go,
            Some("c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx") => Self::CCpp,
            Some(
                "java" | "kt" | "kts" | "cs" | "swift" | "zig" | "php" | "dart" | "scala" | "proto",
            ) => Self::BraceGeneric,
            _ => Self::Plain,
        }
    }

    pub(crate) fn is_code(self) -> bool {
        self != Self::Plain
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeclKind {
    Callable,
    Container,
    ValueBlock,
}

/// Enclosing scope headers pinned above a hit (1-based line numbers).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct EnclosingHeaders {
    /// Nearest enclosing function/method/type header.
    inner: Option<u64>,
    /// Optional enclosing `impl`/`trait`/`class`/`namespace` when `inner` (or a method hit) is indented.
    outer: Option<u64>,
}

/// Precomputed structural analysis for one matched line.
#[derive(Debug, Clone, Copy)]
struct HitPlan {
    /// 1-based matched line number.
    line: u64,
    /// Matched line starts a declaration block (`struct`, `fn`, `def`, `class`, ...).
    is_decl: bool,
    /// Enclosing header(s) above the hit, if any.
    headers: EnclosingHeaders,
}

/// Precomputed structural analysis for one file tuple.
struct FilePlan {
    lines: Vec<String>,
    lang: Lang,
    hits: Vec<HitPlan>,
}

/// One tier in the byte-budget shrinking ladder.
#[derive(Debug, Clone, Copy)]
struct Tier {
    decl_cap: usize,
    body_before: u64,
    body_after: u64,
    plain_before: u64,
    plain_after: u64,
    include_outer: bool,
    include_inner: bool,
}

fn tiers_for(total_matches: u64) -> [Tier; 6] {
    let base_decl = if total_matches <= 2 {
        DECL_CAP_FEW
    } else {
        DECL_CAP_MANY
    };
    [
        Tier {
            decl_cap: base_decl,
            body_before: 1,
            body_after: 5,
            plain_before: 1,
            plain_after: 8,
            include_outer: true,
            include_inner: true,
        },
        Tier {
            decl_cap: base_decl.min(14),
            body_before: 1,
            body_after: 4,
            plain_before: 1,
            plain_after: 5,
            include_outer: true,
            include_inner: true,
        },
        Tier {
            decl_cap: base_decl.min(10),
            body_before: 1,
            body_after: 3,
            plain_before: 1,
            plain_after: 3,
            include_outer: false,
            include_inner: true,
        },
        Tier {
            decl_cap: base_decl.min(6),
            body_before: 1,
            body_after: 2,
            plain_before: 0,
            plain_after: 2,
            include_outer: false,
            include_inner: true,
        },
        Tier {
            decl_cap: 4,
            body_before: 0,
            body_after: 1,
            plain_before: 0,
            plain_after: 1,
            include_outer: false,
            include_inner: true,
        },
        Tier {
            decl_cap: 2,
            body_before: 0,
            body_after: 1,
            plain_before: 0,
            plain_after: 1,
            include_outer: false,
            include_inner: false,
        },
    ]
}

/// Structural X-Ray context for `1..=5` match agent replies.
///
/// Falls back cleanly to `grep::add_micro_context` when no matched file is structured code or no
/// hit triggers declaration expansion or enclosing-header pinning.
pub fn add_xray_context(reply: &mut Value, cap: usize) {
    let m = reply["m"].as_u64().unwrap_or(0);
    if !(1..=XRAY_MAX_MATCHES).contains(&m) {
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

    let mut file_plans: Vec<Option<FilePlan>> = Vec::with_capacity(tuples.len());
    let mut any_source = false;
    let mut any_structural = false;

    for tuple in tuples {
        let Some((lines, hits)) = micro_source(&base, tuple) else {
            file_plans.push(None);
            continue;
        };
        any_source = true;
        let rel = tuple
            .as_array()
            .and_then(|p| p.first())
            .and_then(Value::as_str)
            .unwrap_or("");
        let lang = Lang::from_rel_path(rel);
        let plans: Vec<HitPlan> = hits
            .iter()
            .map(|&n| {
                let p = analyze_hit(&lines, n, lang);
                if p.is_decl || p.headers.inner.is_some() || p.headers.outer.is_some() {
                    any_structural = true;
                }
                p
            })
            .collect();
        file_plans.push(Some(FilePlan {
            lines,
            lang,
            hits: plans,
        }));
    }

    if !any_source {
        return;
    }
    if !any_structural {
        add_micro_context(reply, cap);
        return;
    }

    for tier in tiers_for(m) {
        let mut candidate = reply.clone();
        let Some(rows) = candidate["f"].as_array_mut() else {
            return;
        };
        for (tuple, plan) in rows.iter_mut().zip(&file_plans) {
            if let Some(fp) = plan
                && let Some(parts) = tuple.as_array_mut()
                && parts.len() == 3
            {
                let shown = parts[2].as_array().cloned().unwrap_or_default();
                parts[2] = build_xray_window(&shown, &fp.lines, fp.lang, &fp.hits, tier, cap);
            }
        }
        let payload = agent_payload(&candidate);
        if serde_json::to_string(&payload).map_or(usize::MAX, |s| s.len()) <= XRAY_MAX_BYTES {
            *reply = candidate;
            return;
        }
    }
}

fn analyze_hit(lines: &[String], line_no: u64, lang: Lang) -> HitPlan {
    let idx = (line_no as usize).saturating_sub(1);
    if !lang.is_code() || idx >= lines.len() {
        return HitPlan {
            line: line_no,
            is_decl: false,
            headers: EnclosingHeaders::default(),
        };
    }
    let decl = classify_decl(lines, idx, lang);
    let hit_indent = indent_cols(&lines[idx]);
    if let Some(kind) = decl {
        // Indented method/nested declaration: expand its block AND pin enclosing container if any.
        let outer = if hit_indent > 0 && kind != DeclKind::Container {
            find_enclosing_header(lines, idx, lang, true, MAX_BACKWARD_SCAN).map(|i| i as u64 + 1)
        } else {
            None
        };
        return HitPlan {
            line: line_no,
            is_decl: true,
            headers: EnclosingHeaders { inner: None, outer },
        };
    }
    if hit_indent == 0 {
        return HitPlan {
            line: line_no,
            is_decl: false,
            headers: EnclosingHeaders::default(),
        };
    }
    let inner_idx = find_enclosing_header(lines, idx, lang, false, MAX_BACKWARD_SCAN);
    let outer_idx = inner_idx.and_then(|in_i| {
        if indent_cols(&lines[in_i]) > 0 {
            let used = idx.saturating_sub(in_i);
            let rem = MAX_BACKWARD_SCAN.saturating_sub(used);
            if rem > 0 {
                find_enclosing_header(lines, in_i, lang, true, rem)
            } else {
                None
            }
        } else {
            None
        }
    });
    HitPlan {
        line: line_no,
        is_decl: false,
        headers: EnclosingHeaders {
            inner: inner_idx.map(|i| i as u64 + 1),
            outer: outer_idx.map(|i| i as u64 + 1),
        },
    }
}

fn build_xray_window(
    shown: &[Value],
    lines: &[String],
    lang: Lang,
    plans: &[HitPlan],
    tier: Tier,
    cap: usize,
) -> Value {
    let mut rows: BTreeMap<u64, String> = BTreeMap::new();
    let total_lines = lines.len() as u64;

    let mut add_context = |line_no: u64| {
        if line_no >= 1 && line_no <= total_lines {
            rows.entry(line_no).or_insert_with(|| {
                format!(
                    "{line_no}-{}",
                    micro_line(&lines[line_no as usize - 1], cap)
                )
            });
        }
    };

    for plan in plans {
        let n = plan.line;
        let idx = (n as usize).saturating_sub(1);
        if idx >= lines.len() {
            continue;
        }
        if plan.is_decl {
            let has_outer = tier.include_outer && plan.headers.outer.is_some();
            let eff_decl_cap = if has_outer {
                tier.decl_cap.saturating_sub(1).max(1)
            } else {
                tier.decl_cap
            };
            let end_idx = expand_declaration(lines, idx, lang, eff_decl_cap);
            let block_len = end_idx - idx + 1;
            // Include 1 preceding non-blank line (doc comment / attribute / decorator) when within cap.
            if n > 1 && block_len < eff_decl_cap && !lines[idx - 1].trim().is_empty() {
                add_context(n - 1);
            }
            if tier.include_outer
                && let Some(outer) = plan.headers.outer
            {
                add_context(outer);
            }
            for k in n..=(end_idx as u64 + 1) {
                if k != n {
                    add_context(k);
                }
            }
        } else if plan.headers.inner.is_some() || plan.headers.outer.is_some() {
            if tier.include_outer
                && let Some(outer) = plan.headers.outer
            {
                add_context(outer);
            }
            if tier.include_inner
                && let Some(inner) = plan.headers.inner
            {
                add_context(inner);
            }
            let first = n.saturating_sub(tier.body_before).max(1);
            let last = (n + tier.body_after).min(total_lines);
            for k in first..=last {
                if k != n {
                    add_context(k);
                }
            }
        } else {
            let first = n.saturating_sub(tier.plain_before).max(1);
            let last = (n + tier.plain_after).min(total_lines);
            for k in first..=last {
                if k != n {
                    add_context(k);
                }
            }
        }
    }

    // Original match lines always win over context lines.
    for entry in shown {
        if let Some(s) = entry.as_str()
            && let Some((n, true)) = agent_line_number(s)
        {
            rows.insert(n, s.to_owned());
        }
    }

    rows.into_values()
        .map(Value::from)
        .collect::<Vec<_>>()
        .into()
}

// ---- Whitespace, keyword, and comment helpers ----

pub(crate) fn indent_cols(line: &str) -> usize {
    let mut cols = 0;
    for b in line.bytes() {
        match b {
            b' ' => cols += 1,
            b'\t' => cols += 4,
            _ => break,
        }
    }
    cols
}

pub(crate) fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub(crate) fn is_comment_or_blank(line: &str, lang: Lang) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return true;
    }
    match lang {
        Lang::Python => t.starts_with('#'),
        Lang::Plain => false,
        _ => {
            t.starts_with("//")
                || t.starts_with("/*")
                || t.starts_with("*/")
                || t.starts_with("* ")
                || t == "*"
        }
    }
}

pub(crate) fn strip_kw<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    match rest.as_bytes().first().copied() {
        None => Some(rest),
        Some(b) if !is_ident_byte(b) => Some(rest.trim_start()),
        _ => None,
    }
}

/// Strips a `//` line comment outside quotes from a brace-language line.
pub(crate) fn strip_line_comment(line: &str, lang: Lang) -> &str {
    let b = line.as_bytes();
    let mut k = 0;
    while k < b.len() {
        match b[k] {
            b'/' if b.get(k + 1) == Some(&b'/') => return &line[..k],
            b'"' => k = skip_quoted(b, k, b'"', true),
            b'`' if matches!(lang, Lang::TsJs | Lang::Go) => {
                k = skip_quoted(b, k, b'`', lang == Lang::TsJs);
            }
            b'\'' => {
                if lang == Lang::TsJs {
                    k = skip_quoted(b, k, b'\'', true);
                } else {
                    k = skip_char_literal_or_one(b, k);
                }
            }
            _ => k += 1,
        }
    }
    line
}

pub(crate) fn skip_quoted(b: &[u8], start: usize, quote: u8, allow_escape: bool) -> usize {
    let mut k = start + 1;
    while k < b.len() {
        if allow_escape && b[k] == b'\\' {
            k = (k + 2).min(b.len());
            continue;
        }
        if b[k] == quote {
            return k + 1;
        }
        k += 1;
    }
    b.len()
}

/// Skips a C/Rust/Go char literal (`'x'`, `'\n'`, `'\''`, `'\u{1f}'`), but leaves Rust lifetimes
/// like `'a` or `'static` untouched (advances by 1 byte only).
fn skip_char_literal_or_one(b: &[u8], start: usize) -> usize {
    if b.get(start + 1) == Some(&b'\\') {
        let limit = (start + 12).min(b.len());
        let mut k = start + 2;
        if k < limit {
            k += 1; // escaped char itself
        }
        while k < limit {
            if b[k] == b'\'' {
                return k + 1;
            }
            k += 1;
        }
        return start + 1;
    }
    if b.get(start + 2) == Some(&b'\'') && b.get(start + 1).is_some_and(|&c| c != b'\'') {
        return start + 3;
    }
    start + 1
}

/// Skips a balanced delimiter pair starting at `b[start] == open` (e.g. `(...)` or `<...>`).
pub(crate) fn skip_balanced(s: &str, open: u8, close: u8) -> Option<&str> {
    let b = s.as_bytes();
    if b.first() != Some(&open) {
        return None;
    }
    let mut depth = 0i32;
    for (i, &c) in b.iter().enumerate() {
        if c == open {
            depth += 1;
        } else if c == close {
            depth -= 1;
            if depth == 0 {
                return Some(s[i + 1..].trim_start());
            }
        }
    }
    None
}

/// Checks whether a header starting at `idx` opens a `{` on this line or within `MAX_HEADER_LOOKAHEAD`
/// lines before any `;` (handles multi-line signatures and Allman-style `{`).
fn opens_brace_soon(lines: &[String], idx: usize, lang: Lang) -> bool {
    let end = (idx + MAX_HEADER_LOOKAHEAD).min(lines.len().saturating_sub(1));
    let mut in_block = false;
    let mut paren = 0i32;
    for line in &lines[idx..=end] {
        let mut scan = LineBraceScan::default();
        scan_brace_line(line, lang, &mut in_block, &mut scan);
        for &tok in &scan.tokens {
            match tok {
                Tok::OpenParen => paren += 1,
                Tok::CloseParen => paren -= 1,
                Tok::OpenBrace => return true,
                Tok::Semi if paren <= 0 => return false,
                Tok::Semi => {}
                Tok::CloseBrace => return false,
            }
        }
    }
    false
}

// ---- Language-aware declaration classifier ----

pub(crate) fn classify_decl(lines: &[String], idx: usize, lang: Lang) -> Option<DeclKind> {
    let raw = lines.get(idx)?;
    if is_comment_or_blank(raw, lang) {
        return None;
    }
    let trimmed = raw.trim_start();
    match lang {
        Lang::Rust => classify_rust(trimmed),
        Lang::TsJs => classify_tsjs(lines, idx, trimmed),
        Lang::Python => classify_python(trimmed),
        Lang::Go => classify_go(trimmed),
        Lang::CCpp => classify_ccpp(lines, idx, trimmed),
        Lang::BraceGeneric => classify_generic_brace(trimmed),
        Lang::Plain => None,
    }
}

fn classify_rust(trimmed: &str) -> Option<DeclKind> {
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

    if strip_kw(s, "fn").is_some() {
        return Some(DeclKind::Callable);
    }
    for kw in ["struct", "enum", "trait", "impl", "type", "union"] {
        if strip_kw(s, kw).is_some() {
            return Some(DeclKind::Container);
        }
    }
    if strip_kw(s, "mod").is_some() && strip_line_comment(s, Lang::Rust).contains('{') {
        return Some(DeclKind::Container);
    }
    if s.starts_with("macro_rules!") {
        return Some(DeclKind::Container);
    }
    if saw_const_or_static {
        let code = strip_line_comment(s, Lang::Rust);
        if let Some((_, rhs)) = code.split_once('=')
            && rhs.contains('{')
        {
            return Some(DeclKind::ValueBlock);
        }
    }
    None
}

const TS_CONTROL_KWS: &[&str] = &[
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "else",
    "return",
    "do",
    "try",
    "finally",
    "with",
    "new",
    "typeof",
    "delete",
    "throw",
    "case",
    "yield",
    "await",
    "import",
    "from",
    "super",
    "break",
    "continue",
    "debugger",
    "void",
    "in",
    "instanceof",
    "of",
];

fn classify_tsjs(lines: &[String], idx: usize, trimmed: &str) -> Option<DeclKind> {
    let mut s = trimmed;
    let mut saw_mod = false;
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
            saw_mod = true;
            s = rest;
        } else {
            break;
        }
    }

    if strip_kw(s, "function").is_some() {
        return Some(DeclKind::Callable);
    }
    if let Some(rest) = strip_kw(s, "const") {
        // `export const enum Foo {`
        if strip_kw(rest, "enum").is_some() {
            return Some(DeclKind::Container);
        }
        return classify_ts_binding(lines, idx, rest);
    }
    for kw in ["class", "interface", "type", "enum", "namespace"] {
        if strip_kw(s, kw).is_some() {
            return Some(DeclKind::Container);
        }
    }
    if let Some(rest) = strip_kw(s, "let").or_else(|| strip_kw(s, "var")) {
        return classify_ts_binding(lines, idx, rest);
    }

    // Class / object method: `[modifiers] [get|set] [*|#] ident[<T>](...) {`
    if indent_cols(&lines[idx]) > 0 || saw_mod {
        let mut m = strip_kw(s, "get")
            .or_else(|| strip_kw(s, "set"))
            .unwrap_or(s);
        if let Some(rest) = m.strip_prefix('*').or_else(|| m.strip_prefix('#')) {
            m = rest.trim_start();
        }
        let ident_len = m
            .bytes()
            .take_while(|&b| is_ident_byte(b) || b == b'$')
            .count();
        if ident_len > 0 {
            let ident = &m[..ident_len];
            if !TS_CONTROL_KWS.contains(&ident) {
                let mut after = m[ident_len..].trim_start();
                if after.starts_with('<')
                    && let Some(rest) = skip_balanced(after, b'<', b'>')
                {
                    after = rest;
                }
                if after.starts_with('(') && opens_brace_soon(lines, idx, Lang::TsJs) {
                    return Some(DeclKind::Callable);
                }
                // Class arrow field: `handleClick = async (...) => {`
                if let Some(rhs) = after.strip_prefix('=') {
                    let rhs = rhs.trim_start();
                    if !rhs.starts_with('=')
                        && (rhs.contains("=>") || strip_kw(rhs, "function").is_some())
                        && opens_brace_soon(lines, idx, Lang::TsJs)
                    {
                        return Some(DeclKind::Callable);
                    }
                }
            }
        }
    }
    None
}

fn classify_ts_binding(lines: &[String], idx: usize, after_kw: &str) -> Option<DeclKind> {
    let code = strip_line_comment(after_kw, Lang::TsJs);
    let (_, rhs) = code.split_once('=')?;
    let rhs = rhs.trim();
    if rhs.starts_with('=') {
        return None;
    }
    let arrow_or_fn = rhs.contains("=>")
        || strip_kw(rhs, "function").is_some()
        || strip_kw(rhs, "async")
            .is_some_and(|r| strip_kw(r, "function").is_some() || r.starts_with('('))
        || (rhs.starts_with('(') && has_arrow_soon(lines, idx));
    if arrow_or_fn && opens_brace_soon(lines, idx, Lang::TsJs) {
        return Some(DeclKind::Callable);
    }
    if rhs.starts_with('{') || rhs.ends_with('{') {
        return Some(DeclKind::ValueBlock);
    }
    None
}

fn has_arrow_soon(lines: &[String], idx: usize) -> bool {
    let end = (idx + MAX_HEADER_LOOKAHEAD).min(lines.len().saturating_sub(1));
    lines[idx..=end]
        .iter()
        .any(|l| strip_line_comment(l, Lang::TsJs).contains("=>"))
}

fn classify_python(trimmed: &str) -> Option<DeclKind> {
    if trimmed.starts_with('@') {
        return None;
    }
    let s = strip_kw(trimmed, "async").unwrap_or(trimmed);
    if strip_kw(s, "def").is_some() {
        return Some(DeclKind::Callable);
    }
    if strip_kw(trimmed, "class").is_some() {
        return Some(DeclKind::Container);
    }
    None
}

fn classify_go(trimmed: &str) -> Option<DeclKind> {
    if strip_kw(trimmed, "func").is_some() {
        return Some(DeclKind::Callable);
    }
    if strip_kw(trimmed, "type").is_some() {
        return Some(DeclKind::Container);
    }
    if strip_kw(trimmed, "const").is_some() || strip_kw(trimmed, "var").is_some() {
        let code = strip_line_comment(trimmed, Lang::Go);
        if code.contains('(') || code.contains('{') {
            return Some(DeclKind::ValueBlock);
        }
    }
    None
}

const C_CONTROL_KWS: &[&str] = &[
    "if",
    "for",
    "while",
    "switch",
    "else",
    "return",
    "case",
    "catch",
    "do",
    "goto",
    "sizeof",
    "typeof",
    "delete",
    "throw",
    "co_return",
    "co_await",
    "co_yield",
    "break",
    "continue",
    "default",
];

fn classify_ccpp(lines: &[String], idx: usize, trimmed: &str) -> Option<DeclKind> {
    if trimmed.starts_with('#') {
        return None;
    }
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

    let code = strip_line_comment(s, Lang::CCpp).trim_end();
    for kw in ["struct", "class", "enum", "union", "namespace"] {
        if strip_kw(s, kw).is_some() {
            // Distinguish `struct Node *create(int x) {` from `struct Node {`.
            let brace_pos = code.find('{');
            if let Some(paren_pos) = code.find('(')
                && brace_pos.is_none_or(|b| paren_pos < b)
                && opens_brace_soon(lines, idx, Lang::CCpp)
            {
                return Some(DeclKind::Callable);
            }
            return Some(DeclKind::Container);
        }
    }

    // C/C++ function definition: has `(`, no `=` before `(`, does not end with `;`, opens `{`.
    let first_word_len = trimmed.bytes().take_while(|&b| is_ident_byte(b)).count();
    if first_word_len == 0 {
        return None;
    }
    let first_word = &trimmed[..first_word_len];
    if C_CONTROL_KWS.contains(&first_word) {
        return None;
    }
    let full_code = strip_line_comment(trimmed, Lang::CCpp).trim_end();
    if full_code.ends_with(';') {
        return None;
    }
    let paren = full_code.find('(')?;
    if full_code[..paren].contains('=') {
        return None;
    }
    if opens_brace_soon(lines, idx, Lang::CCpp) {
        return Some(DeclKind::Callable);
    }
    None
}

fn classify_generic_brace(trimmed: &str) -> Option<DeclKind> {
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
        if strip_kw(s, kw).is_some() {
            return Some(DeclKind::Callable);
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
        if strip_kw(s, kw).is_some() {
            return Some(DeclKind::Container);
        }
    }
    None
}

// ---- Forward Declaration Block Expansion ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tok {
    OpenBrace,
    CloseBrace,
    OpenParen,
    CloseParen,
    Semi,
}

#[derive(Default)]
pub(crate) struct LineBraceScan {
    pub(crate) tokens: Vec<Tok>,
}

pub(crate) fn scan_brace_line(
    line: &str,
    lang: Lang,
    in_block_comment: &mut bool,
    out: &mut LineBraceScan,
) {
    out.tokens.clear();
    let b = line.as_bytes();
    let mut k = 0;
    while k < b.len() {
        if *in_block_comment {
            if b[k] == b'*' && b.get(k + 1) == Some(&b'/') {
                *in_block_comment = false;
                k += 2;
            } else {
                k += 1;
            }
            continue;
        }
        match b[k] {
            b'/' if b.get(k + 1) == Some(&b'/') => break,
            b'/' if b.get(k + 1) == Some(&b'*') => {
                *in_block_comment = true;
                k += 2;
            }
            b'"' => k = skip_quoted(b, k, b'"', true),
            b'`' if matches!(lang, Lang::TsJs | Lang::Go) => {
                k = skip_quoted(b, k, b'`', lang == Lang::TsJs);
            }
            b'\'' => {
                if lang == Lang::TsJs {
                    k = skip_quoted(b, k, b'\'', true);
                } else {
                    k = skip_char_literal_or_one(b, k);
                }
            }
            b'{' => {
                out.tokens.push(Tok::OpenBrace);
                k += 1;
            }
            b'}' => {
                out.tokens.push(Tok::CloseBrace);
                k += 1;
            }
            b'(' => {
                out.tokens.push(Tok::OpenParen);
                k += 1;
            }
            b')' => {
                out.tokens.push(Tok::CloseParen);
                k += 1;
            }
            b';' => {
                out.tokens.push(Tok::Semi);
                k += 1;
            }
            _ => k += 1,
        }
    }
}

/// Expands a declaration starting at `start_idx` (0-based) up to matching brace balance or Python
/// dedent, returning the inclusive 0-based end index (at most `max_lines` lines total).
pub(crate) fn expand_declaration(
    lines: &[String],
    start_idx: usize,
    lang: Lang,
    max_lines: usize,
) -> usize {
    if max_lines <= 1 || start_idx + 1 >= lines.len() {
        return start_idx;
    }
    let limit = (start_idx + max_lines - 1).min(lines.len() - 1);
    if lang == Lang::Python {
        expand_python_decl(lines, start_idx, limit)
    } else {
        expand_brace_decl(lines, start_idx, limit, lang)
    }
}

fn expand_brace_decl(lines: &[String], start_idx: usize, limit: usize, lang: Lang) -> usize {
    let mut opened_brace = false;
    let mut brace_depth = 0i32;
    let mut paren_depth = 0i32;
    let mut in_block_comment = false;
    let mut scan = LineBraceScan::default();

    for i in start_idx..=limit {
        scan_brace_line(&lines[i], lang, &mut in_block_comment, &mut scan);
        let mut saw_top_semi = false;
        for &tok in &scan.tokens {
            match tok {
                Tok::OpenBrace => {
                    opened_brace = true;
                    brace_depth += 1;
                }
                Tok::CloseBrace => {
                    brace_depth -= 1;
                }
                Tok::OpenParen => {
                    paren_depth += 1;
                }
                Tok::CloseParen => {
                    paren_depth -= 1;
                }
                Tok::Semi => {
                    if !opened_brace && brace_depth == 0 && paren_depth <= 0 {
                        saw_top_semi = true;
                    }
                }
            }
        }
        if opened_brace && brace_depth <= 0 {
            return i;
        }
        if !opened_brace && saw_top_semi {
            return i;
        }
        if !opened_brace && paren_depth <= 0 {
            let next_continues = lines.get(i + 1).is_some_and(|next| {
                let nt = next.trim();
                nt.starts_with('{')
                    || nt.starts_with("where")
                    || nt.starts_with("extends")
                    || nt.starts_with("implements")
                    || nt.starts_with(':')
                    || nt.starts_with('|')
                    || nt.starts_with('&')
                    || nt.starts_with("->")
                    || nt.starts_with("=>")
            });
            let cur_code = strip_line_comment(&lines[i], lang).trim_end();
            let cur_continues = cur_code.ends_with(',')
                || cur_code.ends_with('(')
                || cur_code.ends_with('<')
                || cur_code.ends_with('=')
                || cur_code.ends_with('|')
                || cur_code.ends_with('&')
                || cur_code.ends_with("->")
                || cur_code.ends_with("=>")
                || cur_code.ends_with("where")
                || cur_code.ends_with(':');
            if (!cur_continues && !next_continues) || i - start_idx >= MAX_HEADER_LOOKAHEAD + 2 {
                return i;
            }
        }
    }
    limit
}

fn expand_python_decl(lines: &[String], start_idx: usize, limit: usize) -> usize {
    let base_indent = indent_cols(&lines[start_idx]);
    let mut paren_depth = 0i32;
    let mut header_done = false;
    let mut header_end = start_idx;

    // 1. Walk past multi-line `def foo(\n ...\n) -> Ret:` header until `:` at paren_depth == 0.
    for (i, line) in lines.iter().enumerate().take(limit + 1).skip(start_idx) {
        let (delta, colon_pos) = scan_python_header_line(line, paren_depth);
        paren_depth += delta;
        header_end = i;
        if let Some(pos) = colon_pos {
            header_done = true;
            // Check for one-line suite (`def foo(): return 1`).
            let tail = line[pos + 1..].trim();
            if !tail.is_empty() && !tail.starts_with('#') {
                return i;
            }
            break;
        }
    }
    if !header_done {
        return header_end;
    }

    // 2. Walk indented suite until dedent (`indent <= base_indent`), respecting triple quotes.
    let mut last_body = header_end;
    let mut triple_quote: Option<&'static str> = None;
    for (i, line) in lines
        .iter()
        .enumerate()
        .take(limit + 1)
        .skip(header_end + 1)
    {
        let trimmed = line.trim();
        if let Some(delim) = triple_quote {
            last_body = i;
            if contains_unescaped_triple(line, delim) {
                triple_quote = None;
            }
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            if indent_cols(line) > base_indent {
                last_body = i;
            }
            continue;
        }
        if indent_cols(line) <= base_indent {
            return last_body;
        }
        last_body = i;
        triple_quote = opens_triple_quote(line);
    }
    last_body
}

/// Scans a Python header line tracking `()[]{}` balance outside quotes/comments.
/// Returns `(net_paren_delta, Some(byte_pos_of_header_colon))` if `:` appeared at depth 0.
fn scan_python_header_line(line: &str, start_depth: i32) -> (i32, Option<usize>) {
    let b = line.as_bytes();
    let mut k = 0;
    let mut depth = start_depth;
    let mut header_colon = None;
    while k < b.len() {
        match b[k] {
            b'#' => break,
            b'"' => k = skip_quoted(b, k, b'"', true),
            b'\'' => k = skip_quoted(b, k, b'\'', true),
            b'(' | b'[' | b'{' => {
                depth += 1;
                k += 1;
            }
            b')' | b']' | b'}' => {
                depth -= 1;
                k += 1;
            }
            b':' if depth <= 0 => {
                header_colon = Some(k);
                k += 1;
            }
            _ => k += 1,
        }
    }
    (depth - start_depth, header_colon)
}

fn opens_triple_quote(line: &str) -> Option<&'static str> {
    let b = line.as_bytes();
    let mut k = 0;
    let mut open: Option<&'static str> = None;
    while k < b.len() {
        if let Some(delim) = open {
            if b[k] == b'\\' {
                k = (k + 2).min(b.len());
                continue;
            }
            if b[k..].starts_with(delim.as_bytes()) {
                open = None;
                k += 3;
                continue;
            }
            k += 1;
            continue;
        }
        match b[k] {
            b'#' => break,
            b'"' if b[k..].starts_with(b"\"\"\"") => {
                open = Some("\"\"\"");
                k += 3;
            }
            b'\'' if b[k..].starts_with(b"'''") => {
                open = Some("'''");
                k += 3;
            }
            b'"' => k = skip_quoted(b, k, b'"', true),
            b'\'' => k = skip_quoted(b, k, b'\'', true),
            _ => k += 1,
        }
    }
    open
}

fn contains_unescaped_triple(line: &str, delim: &str) -> bool {
    let b = line.as_bytes();
    let d = delim.as_bytes();
    let mut k = 0;
    let mut count = 0usize;
    while k < b.len() {
        if b[k] == b'\\' {
            k = (k + 2).min(b.len());
            continue;
        }
        if b[k..].starts_with(d) {
            count += 1;
            k += 3;
            continue;
        }
        k += 1;
    }
    count % 2 == 1
}

// ---- Backward Enclosing Header Scanner ----

/// Finds the nearest enclosing declaration header above `start_idx` within `max_back` lines.
/// When `container_only` is true, only matches `DeclKind::Container` (`impl`, `trait`, `class`, ...).
pub(crate) fn find_enclosing_header(
    lines: &[String],
    start_idx: usize,
    lang: Lang,
    container_only: bool,
    max_back: usize,
) -> Option<usize> {
    if start_idx == 0 || max_back == 0 {
        return None;
    }
    let min_idx = start_idx.saturating_sub(max_back);
    if lang == Lang::Python {
        find_python_enclosing(lines, start_idx, min_idx, container_only)
    } else {
        find_brace_enclosing(lines, start_idx, min_idx, lang, container_only)
    }
}

fn accepts_enclosing_kind(kind: DeclKind, indent: usize, container_only: bool) -> bool {
    if container_only {
        kind == DeclKind::Container
    } else {
        match kind {
            DeclKind::Callable | DeclKind::Container => true,
            DeclKind::ValueBlock => indent == 0,
        }
    }
}

fn find_brace_enclosing(
    lines: &[String],
    start_idx: usize,
    min_idx: usize,
    lang: Lang,
    container_only: bool,
) -> Option<usize> {
    let mut depth = 0i32;
    let mut min_depth = 0i32;
    let mut scan = LineBraceScan::default();

    for i in (min_idx..start_idx).rev() {
        if is_comment_or_blank(&lines[i], lang) {
            continue;
        }
        let mut dummy_block = false;
        scan_brace_line(&lines[i], lang, &mut dummy_block, &mut scan);
        let mut opened_enclosing = false;
        for &tok in scan.tokens.iter().rev() {
            match tok {
                Tok::CloseBrace => depth += 1,
                Tok::OpenBrace => {
                    depth -= 1;
                    if depth < min_depth {
                        min_depth = depth;
                        opened_enclosing = true;
                    }
                }
                _ => {}
            }
        }
        if !opened_enclosing {
            continue;
        }
        if let Some(hdr_idx) = resolve_header_for_open_brace(lines, i, lang, container_only) {
            return Some(hdr_idx);
        }
    }
    None
}

/// Given `open_idx` which opened an enclosing `{`, checks `open_idx` itself and walks back up to
/// `MAX_HEADER_LOOKBACK` lines to locate the start of a multi-line header (`pub fn foo(\n...\n) {`).
fn resolve_header_for_open_brace(
    lines: &[String],
    open_idx: usize,
    lang: Lang,
    container_only: bool,
) -> Option<usize> {
    if let Some(kind) = classify_decl(lines, open_idx, lang)
        && accepts_enclosing_kind(kind, indent_cols(&lines[open_idx]), container_only)
    {
        return Some(open_idx);
    }
    let look_min = open_idx.saturating_sub(MAX_HEADER_LOOKBACK);
    let mut scan = LineBraceScan::default();
    for j in (look_min..open_idx).rev() {
        if is_comment_or_blank(&lines[j], lang) {
            continue;
        }
        let mut dummy_block = false;
        scan_brace_line(&lines[j], lang, &mut dummy_block, &mut scan);
        // Never cross a previous statement/block boundary while walking back through a signature.
        if scan
            .tokens
            .iter()
            .any(|t| matches!(t, Tok::OpenBrace | Tok::CloseBrace | Tok::Semi))
        {
            break;
        }
        if let Some(kind) = classify_decl(lines, j, lang)
            && accepts_enclosing_kind(kind, indent_cols(&lines[j]), container_only)
        {
            return Some(j);
        }
    }
    None
}

fn find_python_enclosing(
    lines: &[String],
    start_idx: usize,
    min_idx: usize,
    container_only: bool,
) -> Option<usize> {
    let mut min_indent = indent_cols(&lines[start_idx]);
    if min_indent == 0 {
        return None;
    }
    let mut in_triple: Option<&'static str> = None;
    for i in (min_idx..start_idx).rev() {
        let line = &lines[i];
        if let Some(delim) = in_triple {
            if contains_unescaped_triple(line, delim) {
                in_triple = None;
            }
            continue;
        }
        if is_comment_or_blank(line, Lang::Python) {
            continue;
        }
        let trimmed = line.trim();
        let mut entered_triple = false;
        for delim in ["\"\"\"", "'''"] {
            if contains_unescaped_triple(line, delim) {
                // Skip entering a triple quote on an opening line like `"""Doc`.
                let after_prefix =
                    trimmed.trim_start_matches(['r', 'R', 'f', 'F', 'b', 'B', 'u', 'U']);
                let is_open_only = after_prefix.starts_with(delim) && after_prefix.len() > 3;
                if !is_open_only {
                    in_triple = Some(delim);
                }
                entered_triple = true;
                break;
            }
        }
        if entered_triple {
            continue;
        }
        let ind = indent_cols(line);
        if ind >= min_indent {
            continue;
        }
        min_indent = ind;
        if let Some(kind) = classify_decl(lines, i, Lang::Python)
            && accepts_enclosing_kind(kind, ind, container_only)
        {
            return Some(i);
        }
        // Multi-line `def foo(\n    a: int,\n) -> bool:` closes with `)...:` at the def's indent.
        let trimmed_start = line.trim_start();
        if trimmed_start.starts_with(')') {
            let look_min = i.saturating_sub(MAX_HEADER_LOOKBACK).max(min_idx);
            for j in (look_min..i).rev() {
                if is_comment_or_blank(&lines[j], Lang::Python) {
                    continue;
                }
                let j_ind = indent_cols(&lines[j]);
                if j_ind == ind
                    && let Some(kind) = classify_decl(lines, j, Lang::Python)
                    && accepts_enclosing_kind(kind, j_ind, container_only)
                {
                    return Some(j);
                }
                if j_ind < ind {
                    break;
                }
            }
        }
        if min_indent == 0 {
            break;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "hd-xray-{tag}-{}-{}",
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

    fn reply_for(dir: &Path, rel: &str, m: u64, lines: Value) -> Value {
        json!({
            "id": 1,
            "ok": true,
            "b": dir.to_string_lossy(),
            "m": m,
            "total_matching_files": 1,
            "us": 5,
            "f": [[rel, m, lines]]
        })
    }

    #[test]
    fn expands_14_line_rust_struct_with_lifetime_completely() {
        let d = TempDir::new("rs-struct");
        let src = "\
use std::path::PathBuf;

/// Compaction policy configuration.
pub struct CompactionConfig<'a> {
    pub name: &'a str,
    pub max_segment_bytes: u64,
    pub min_retain_epochs: u32,
    pub compression_level: i32,
    pub strict_crc: bool,
    pub bloom_bits: u16,
    pub wal_sync: bool,
    pub parallel_workers: usize,
    pub staging_dir: PathBuf,
    pub verify_on_boot: bool,
    pub max_open_files: u32,
    pub throttle_mb_s: u32,
}

pub fn unrelated_after() {}
";
        fs::write(d.0.join("cfg.rs"), src).unwrap();
        let mut r = reply_for(
            &d.0,
            "cfg.rs",
            1,
            json!(["4:pub struct CompactionConfig<'a> {"]),
        );
        add_xray_context(&mut r, 160);
        let rows: Vec<&str> = r["f"][0][2]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            rows.first(),
            Some(&"3-/// Compaction policy configuration.")
        );
        assert_eq!(rows.last(), Some(&"17-}"));
        assert!(rows.contains(&"16-pub throttle_mb_s: u32,"), "{rows:?}");
        assert!(
            !rows.iter().any(|l| l.contains("unrelated_after")),
            "{rows:?}"
        );
        let bytes = serde_json::to_string(&agent_payload(&r)).unwrap().len();
        assert!(bytes <= XRAY_MAX_BYTES, "{bytes} bytes");
    }

    #[test]
    fn pins_enclosing_rust_multiline_fn_header_35_lines_up() {
        let d = TempDir::new("rs-pin");
        let mut lines = vec![
            "fn sibling_before() {".to_owned(),
            "    let ignore = 1;".to_owned(),
            "}".to_owned(),
            String::new(),
            "pub async fn reconcile_wal_epoch<S: Storage>(".to_owned(),
            "    engine: &mut Engine,".to_owned(),
            "    epoch: u64,".to_owned(),
            ") -> Result<(), Error> {".to_owned(),
        ];
        for i in 0..28 {
            lines.push(format!("    let step_{i} = {i};"));
        }
        lines.push("    if strict_crc {".to_owned());
        lines.push("        let ok = verify_quantum_merkle_proof(epoch)?;".to_owned());
        lines.push("        assert!(ok);".to_owned());
        lines.push("    }".to_owned());
        lines.push("    Ok(())".to_owned());
        lines.push("}".to_owned());
        fs::write(d.0.join("wal.rs"), lines.join("\n") + "\n").unwrap();

        let hit_line = 38;
        let mut r = reply_for(
            &d.0,
            "wal.rs",
            1,
            json!([format!(
                "{hit_line}:let ok = verify_quantum_merkle_proof(epoch)?;"
            )]),
        );
        add_xray_context(&mut r, 160);
        let rows: Vec<&str> = r["f"][0][2]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            rows[0], "5-pub async fn reconcile_wal_epoch<S: Storage>(",
            "{rows:?}"
        );
        assert!(
            !rows.iter().any(|l| l.contains("sibling_before")),
            "{rows:?}"
        );
        assert!(rows.contains(&"37-if strict_crc {"), "{rows:?}");
        assert!(rows.contains(&"42-}"), "{rows:?}");
    }

    #[test]
    fn expands_python_def_to_dedent_and_pins_class_plus_method() {
        let d = TempDir::new("py");
        let src = "\
class KemVerifier:
    def other(self):
        return 0

    async def verify_kem(
        self,
        pk: bytes,
    ) -> bool:
        \"\"\"Docstring with
unindented line inside.\"\"\"
        if not pk:
            return False
        step_a = 1
        step_b = 2
        step_c = 3
        step_d = 4
        step_e = 5
        step_f = 6
        step_g = 7
        return check_hybrid(pk)


def after_class():
    pass
";
        fs::write(d.0.join("verify.py"), src).unwrap();

        // 1. Hit on `async def verify_kem(` expands whole method and pins `class KemVerifier:`.
        let mut r = reply_for(&d.0, "verify.py", 1, json!(["5:async def verify_kem("]));
        add_xray_context(&mut r, 160);
        let rows: Vec<&str> = r["f"][0][2]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(rows[0], "1-class KemVerifier:", "{rows:?}");
        assert!(rows.contains(&"20-return check_hybrid(pk)"), "{rows:?}");
        assert!(!rows.iter().any(|l| l.contains("after_class")), "{rows:?}");

        // 2. Hit deep inside `verify_kem` pins both `class KemVerifier:` and `async def verify_kem(`.
        let mut r2 = reply_for(&d.0, "verify.py", 1, json!(["20:return check_hybrid(pk)"]));
        add_xray_context(&mut r2, 160);
        let rows2: Vec<&str> = r2["f"][0][2]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(rows2[0], "1-class KemVerifier:", "{rows2:?}");
        assert_eq!(rows2[1], "5-async def verify_kem(", "{rows2:?}");
        assert!(rows2.contains(&"19-step_g = 7"), "{rows2:?}");
    }

    #[test]
    fn handles_else_blocks_without_false_enclosing_match() {
        let d = TempDir::new("else");
        let src = "\
fn outer_target() {
    if a {
        one();
    } else {
        two();
    }
    let filler1 = 1;
    let filler2 = 2;
    let filler3 = 3;
    let filler4 = 4;
    let hit = special_call();
}
";
        fs::write(d.0.join("e.rs"), src).unwrap();
        let mut r = reply_for(&d.0, "e.rs", 1, json!(["11:let hit = special_call();"]));
        add_xray_context(&mut r, 160);
        let rows: Vec<&str> = r["f"][0][2]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(rows[0], "1-fn outer_target() {", "{rows:?}");
    }
}
