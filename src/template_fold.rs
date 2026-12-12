//! Repetitive call-site template folding and shared directory trie compression for agent grep
//! replies.
//!
//! When a broad agent search returns more than 8 match hits across sharded or repetitive modules:
//! 1. Top `<= 6` highest-signal / definition files are emitted first, unmodified.
//! 2. Matched lines are normalized (`"..."` -> `"*"`, `'...'` -> `'*'`, integer literals -> `#`).
//!    Whenever `>= 4` non-definition hits share one normalized template, the first `2` concrete
//!    examples are kept and the remaining `K` hits across `F` files are folded into one summary
//!    record: `{"fold":{"tpl":"...","hits":K,"files":F,"sample_paths":["...","..."]}}`.
//! 3. Remaining emitted file tuples sharing deep directory prefixes are compressed via a lossless
//!    shared directory trie table (`"p":{"@0":"..."}`, path `"@0/file.rs"`).
//! 4. Top-level totals (`m`, `total_matching_files`, `stats`) are never modified.

use crate::format;
use crate::grep::{GrepOpts, Output, context_pair};
use crate::tier0::REDACTED;
use serde_json::{Map, Value, json};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Minimum returned match hits required to activate folding (`> 8`).
pub const FOLD_MIN_TOTAL_HITS: usize = 9;
/// Minimum non-definition hits sharing one normalized template before folding kicks in.
pub const FOLD_MIN_TEMPLATE_HITS: usize = 8;
/// Concrete call-site examples retained verbatim per folded template.
pub const FOLD_KEEP_EXAMPLES: usize = 2;
pub const FOLD_MIN_COLLAPSED_HITS: usize = 6;
pub const FOLD_MIN_NET_BYTES_SAVED: usize = 320;
pub const FOLD_MIN_REPLY_BYTES: usize = 1_200;
/// Maximum highest-signal / definition files preserved first unmodified.
pub const MAX_PRESERVED_DEF_FILES: usize = 6;
/// Representative sample paths emitted per fold summary record.
pub const FOLD_SAMPLE_PATHS: usize = 2;

const TRIE_MIN_FILES: usize = 3;
const TRIE_MIN_PREFIX_LEN: usize = 12;
const TRIE_MIN_NET_SAVINGS: usize = 24;
const TRIE_MAX_PREFIXES: usize = 8;

/// Whether template folding should run for this grep invocation: agent match output only,
/// never raw `--json`/`-j`, `--no-fold`, explicit context, `-o`, `-v`, `-L`, `-l`, or `-c`.
pub fn wants_template_fold(o: &GrepOpts) -> bool {
    o.agent
        && !o.json
        && !o.no_fold
        && o.output == Output::Matches
        && !o.only_matching
        && !o.invert
        && !o.files_without_match
        && context_pair(o) == (0, 0)
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn prev_non_ws_byte(bytes: &[u8], idx: usize) -> Option<u8> {
    bytes[..idx]
        .iter()
        .rev()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
}

/// Finds the closing quote byte matching `bytes[open]`, honoring backslash escapes.
fn find_closing_quote(bytes: &[u8], open: usize, quote: u8) -> Option<usize> {
    let mut i = open + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Optional integer type suffix (`u64`, `usize`, `i32`, `ull`, etc.) immediately following digits.
fn int_suffix_len(bytes: &[u8], start: usize) -> usize {
    const SUFFIXES: [&[u8]; 22] = [
        b"usize", b"isize", b"u128", b"i128", b"u64", b"i64", b"u32", b"i32", b"u16", b"i16",
        b"u8", b"i8", b"ull", b"ULL", b"ul", b"UL", b"ll", b"LL", b"u", b"U", b"l", b"L",
    ];
    let rest = &bytes[start..];
    for suf in SUFFIXES {
        if rest.starts_with(suf) && !rest.get(suf.len()).is_some_and(|&b| is_ident_byte(b)) {
            return suf.len();
        }
    }
    if rest.starts_with(b"n") && !rest.get(1).is_some_and(|&b| is_ident_byte(b)) {
        return 1;
    }
    0
}

/// Attempts to consume an integer literal starting at `bytes[start]`. Returns the exclusive end
/// byte offset if `bytes[start..]` begins a valid standalone integer literal.
fn consume_int_literal(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && is_ident_byte(bytes[start - 1]) {
        return None;
    }
    if !bytes[start].is_ascii_digit() {
        return None;
    }
    let mut i = start;
    if bytes[start] == b'0' && start + 2 < bytes.len() {
        match bytes[start + 1] {
            b'x' | b'X' if bytes[start + 2].is_ascii_hexdigit() => {
                i = start + 2;
                while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    i += 1;
                }
            }
            b'b' | b'B' if matches!(bytes[start + 2], b'0' | b'1') => {
                i = start + 2;
                while i < bytes.len() && matches!(bytes[i], b'0' | b'1' | b'_') {
                    i += 1;
                }
            }
            b'o' | b'O' if matches!(bytes[start + 2], b'0'..=b'7') => {
                i = start + 2;
                while i < bytes.len() && matches!(bytes[i], b'0'..=b'7' | b'_') {
                    i += 1;
                }
            }
            _ => {}
        }
    }
    if i == start {
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
            i += 1;
        }
    }
    let suf = int_suffix_len(bytes, i);
    let end = i + suf;
    if bytes.get(end).is_some_and(|&b| is_ident_byte(b)) {
        return None;
    }
    Some(end)
}

/// Normalizes a matched line into a structural template: trims outer whitespace, replaces string
/// literals `"..."` -> `"*"` (and safe single-quoted strings `'...'` -> `'*'`), and replaces
/// standalone integer literals with `#` without mangling identifiers like `u64` or `shard_01`.
pub fn normalize_template(line: &str) -> String {
    let trimmed = line.trim();
    let bytes = trimmed.as_bytes();
    let mut out = String::with_capacity(trimmed.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                if let Some(end) = find_closing_quote(bytes, i, b'"') {
                    out.push_str("\"*\"");
                    i = end + 1;
                } else {
                    out.push('"');
                    i += 1;
                }
            }
            b'\'' => {
                let prev_ident = i > 0 && is_ident_byte(bytes[i - 1]);
                let prev_lifetime_ctx = matches!(prev_non_ws_byte(bytes, i), Some(b'&' | b'<'));
                if !prev_ident
                    && !prev_lifetime_ctx
                    && let Some(end) = find_closing_quote(bytes, i, b'\'')
                    && !bytes.get(end + 1).is_some_and(|&b| is_ident_byte(b))
                {
                    out.push_str("'*'");
                    i = end + 1;
                } else {
                    out.push('\'');
                    i += 1;
                }
            }
            b'0'..=b'9' => {
                if let Some(end) = consume_int_literal(bytes, i) {
                    out.push('#');
                    i = end;
                } else {
                    out.push(bytes[i] as char);
                    i += 1;
                }
            }
            _ => {
                let ch = trimmed[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

fn strip_word<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    if rest.is_empty() || rest.as_bytes()[0].is_ascii_whitespace() {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn strip_pub_prefix(s: &str) -> Option<&str> {
    let rest = s.strip_prefix("pub")?;
    let first = *rest.as_bytes().first()?;
    if first.is_ascii_whitespace() {
        return Some(rest.trim_start());
    }
    if first == b'(' {
        let close = rest.find(')')?;
        return Some(rest[close + 1..].trim_start());
    }
    None
}

fn strip_extern_prefix(s: &str) -> Option<&str> {
    let rest = strip_word(s, "extern")?;
    if rest.starts_with("crate") && rest.as_bytes().get(5).is_some_and(u8::is_ascii_whitespace) {
        return None;
    }
    if rest.starts_with('"')
        && let Some(end) = find_closing_quote(rest.as_bytes(), 0, b'"')
    {
        return Some(rest[end + 1..].trim_start());
    }
    Some(rest)
}

/// Scores whether a trimmed code line declares a symbol or definition:
/// - `3`: primary declaration (`fn`, `struct`, `enum`, `trait`, `impl`, `type`, `mod`,
///   `macro_rules!`, `class`, `def`, `interface`, `function`, `func`, `typedef`, `namespace`,
///   `protocol`, `record`, `module`, `#define`).
/// - `2`: `const` / `static` declaration.
/// - `0`: call site, comment, import, or regular statement.
pub fn definition_strength(text: &str) -> u8 {
    let s = text.trim();
    if s.is_empty() {
        return 0;
    }
    if s.starts_with("//") || s.starts_with("/*") || s.starts_with('*') || s.starts_with("--") {
        return 0;
    }
    if s.starts_with('#') && !(s.starts_with("#define ") || s.starts_with("#define\t")) {
        return 0;
    }
    if strip_word(s, "use").is_some()
        || strip_word(s, "import").is_some()
        || strip_word(s, "from").is_some()
        || s.starts_with("extern crate ")
    {
        return 0;
    }

    let mut cur = s;
    for _ in 0..4 {
        if let Some(next) = strip_pub_prefix(cur) {
            cur = next;
            continue;
        }
        if let Some(next) = strip_extern_prefix(cur) {
            cur = next;
            continue;
        }
        let mut advanced = None;
        for modifier in [
            "export",
            "default",
            "async",
            "unsafe",
            "abstract",
            "final",
            "virtual",
            "inline",
            "declare",
            "override",
            "readonly",
            "private",
            "protected",
            "public",
            "internal",
            "open",
            "sealed",
            "data",
        ] {
            if let Some(next) = strip_word(cur, modifier) {
                advanced = Some(next);
                break;
            }
        }
        let Some(next) = advanced else {
            break;
        };
        cur = next;
    }

    if let Some(after_const) = strip_word(cur, "const") {
        if strip_word(after_const, "fn").is_some()
            || strip_word(after_const, "unsafe").is_some_and(|r| strip_word(r, "fn").is_some())
        {
            return 3;
        }
        return 2;
    }
    if strip_word(cur, "static").is_some() {
        return 2;
    }
    if cur.starts_with("macro_rules!") {
        return 3;
    }
    if let Some(rest) = cur.strip_prefix("impl")
        && rest
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b'<')
    {
        return 3;
    }
    for kw in [
        "fn",
        "struct",
        "enum",
        "trait",
        "type",
        "mod",
        "def",
        "class",
        "interface",
        "function",
        "func",
        "typedef",
        "namespace",
        "protocol",
        "record",
        "module",
        "#define",
    ] {
        if strip_word(cur, kw).is_some() {
            return 3;
        }
    }
    0
}

/// True when `text` is a symbol/type/function/constant definition line.
pub fn is_definition_line(text: &str) -> bool {
    definition_strength(text) >= 2
}

/// Parses one agent line entry: returns `Some((is_match, line_text))` for `"N:text"` / `"N-text"`,
/// or `None` for non-numbered sentinels such as `<redacted-secret-file>`.
fn parse_agent_line(raw: &str) -> Option<(bool, &str)> {
    let digits = raw.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    match raw.as_bytes().get(digits) {
        Some(b':') => Some((true, &raw[digits + 1..])),
        Some(b'-') => Some((false, &raw[digits + 1..])),
        _ => None,
    }
}

fn is_test_or_bench_rel(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split(['/', '\\']).collect();
    for dir in &parts[..parts.len().saturating_sub(1)] {
        let lower = dir.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "tests" | "test" | "benches" | "bench" | "__tests__" | "__mocks__" | "fixtures"
        ) {
            return true;
        }
    }
    if let Some(name) = parts.last() {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("test_")
            || lower.ends_with("_test.rs")
            || lower.ends_with("_test.go")
            || lower.ends_with(".test.ts")
            || lower.ends_with(".spec.ts")
            || lower.ends_with(".test.js")
            || lower.ends_with(".spec.js")
        {
            return true;
        }
    }
    false
}

struct ParsedLine {
    raw: String,
    line_no: Option<u64>,
    is_match: bool,
    template: String,
    def_strength: u8,
}

struct ParsedFile {
    orig_idx: usize,
    rel: String,
    match_count: u64,
    lines: Vec<ParsedLine>,
    is_redacted: bool,
    has_context: bool,
    is_test: bool,
    max_def_strength: u8,
}

struct FoldBucket {
    tpl: String,
    first_seen: usize,
    hits: u64,
    files: Vec<(String, Vec<u64>)>,
    file_set: HashMap<String, usize>,
    folded_lines_bytes: usize,
}

fn format_sample_address(rel: &str, lines: &[u64]) -> String {
    if lines.is_empty() {
        return rel.to_owned();
    }
    let joined: Vec<String> = lines.iter().map(u64::to_string).collect();
    format!("{rel}:{}", joined.join("+"))
}

fn build_fold_value(bucket: &FoldBucket, emitted_paths: &HashSet<String>) -> Value {
    let novel: Vec<&(String, Vec<u64>)> = bucket
        .files
        .iter()
        .filter(|(p, _)| !emitted_paths.contains(p))
        .collect();
    let pool: Vec<String> = if novel.is_empty() {
        bucket
            .files
            .iter()
            .map(|(p, ls)| format_sample_address(p, ls))
            .collect()
    } else {
        novel
            .into_iter()
            .map(|(p, ls)| format_sample_address(p, ls))
            .collect()
    };
    let sample_paths: Vec<String> = if pool.len() <= FOLD_SAMPLE_PATHS {
        pool
    } else {
        vec![pool[0].clone(), pool[pool.len() - 1].clone()]
    };
    json!({
        "fold": {
            "tpl": bucket.tpl,
            "hits": bucket.hits,
            "files": bucket.files.len() as u64,
            "sample_paths": sample_paths,
        }
    })
}

/// Applies definition-first preservation, repetitive call-site template folding, and shared
/// directory trie compression to an agent grep reply in place.
///
/// Guarantees:
/// - Replies with `<= 8` returned match hits are untouched.
/// - Top `<= 6` highest-signal / definition files are emitted first, completely unmodified.
/// - Every definition hit and every redacted secret file is preserved verbatim.
/// - `m`, `total_matching_files`, `stats`, and `b` are never altered.
pub fn fold_agent_reply(reply: &mut Value) {
    let Some(obj) = reply.as_object_mut() else {
        return;
    };
    let Some(raw_f) = obj.get("f").and_then(Value::as_array) else {
        return;
    };
    if raw_f.is_empty() {
        return;
    }

    let mut files = Vec::with_capacity(raw_f.len());
    let mut total_returned_hits = 0usize;
    for (orig_idx, entry) in raw_f.iter().enumerate() {
        let Some(parts) = entry.as_array().filter(|p| p.len() == 3) else {
            return;
        };
        let Some(rel) = parts[0].as_str() else {
            return;
        };
        let Some(match_count) = parts[1].as_u64() else {
            return;
        };
        let Some(raw_lines) = parts[2].as_array() else {
            return;
        };

        let mut parsed_lines = Vec::with_capacity(raw_lines.len());
        let mut is_redacted = false;
        let mut has_context = false;
        let mut max_def_strength = 0u8;

        for line_val in raw_lines {
            let Some(raw) = line_val.as_str() else {
                return;
            };
            if raw == REDACTED {
                is_redacted = true;
                parsed_lines.push(ParsedLine {
                    raw: raw.to_owned(),
                    line_no: None,
                    is_match: false,
                    template: String::new(),
                    def_strength: 0,
                });
                continue;
            }
            let line_no = crate::grep::agent_line_number(raw).map(|(n, _)| n);
            match parse_agent_line(raw) {
                Some((true, text)) => {
                    total_returned_hits += 1;
                    let def_strength = definition_strength(text);
                    max_def_strength = max_def_strength.max(def_strength);
                    parsed_lines.push(ParsedLine {
                        raw: raw.to_owned(),
                        line_no,
                        is_match: true,
                        template: normalize_template(text),
                        def_strength,
                    });
                }
                Some((false, _)) => {
                    has_context = true;
                    parsed_lines.push(ParsedLine {
                        raw: raw.to_owned(),
                        line_no,
                        is_match: false,
                        template: String::new(),
                        def_strength: 0,
                    });
                }
                None => {
                    parsed_lines.push(ParsedLine {
                        raw: raw.to_owned(),
                        line_no,
                        is_match: false,
                        template: String::new(),
                        def_strength: 0,
                    });
                }
            }
        }

        files.push(ParsedFile {
            orig_idx,
            rel: rel.to_owned(),
            match_count,
            lines: parsed_lines,
            is_redacted,
            has_context,
            is_test: is_test_or_bench_rel(rel),
            max_def_strength,
        });
    }

    if total_returned_hits < FOLD_MIN_TOTAL_HITS {
        return;
    }

    // Global template frequencies to identify unique one-off line shapes for signal ranking.
    let mut global_tpl_counts: HashMap<&str, usize> = HashMap::new();
    for file in &files {
        if file.is_redacted {
            continue;
        }
        for line in &file.lines {
            if line.is_match {
                *global_tpl_counts.entry(line.template.as_str()).or_insert(0) += 1;
            }
        }
    }

    // Step 1: Select top <= 6 definition / highest-signal files to preserve first, unmodified.
    let mut top_candidates: Vec<(bool, Reverse<u8>, Reverse<bool>, usize)> = Vec::new();
    for file in &files {
        if file.is_redacted {
            continue;
        }
        let has_unique_shape = file
            .lines
            .iter()
            .any(|l| l.is_match && global_tpl_counts.get(l.template.as_str()) == Some(&1));
        if file.max_def_strength >= 2 || has_unique_shape {
            top_candidates.push((
                file.is_test,
                Reverse(file.max_def_strength),
                Reverse(has_unique_shape),
                file.orig_idx,
            ));
        }
    }
    top_candidates.sort_unstable();
    top_candidates.truncate(MAX_PRESERVED_DEF_FILES);

    let mut is_preserved_top = vec![false; files.len()];
    let preserved_order: Vec<usize> = top_candidates
        .into_iter()
        .map(|(_, _, _, idx)| {
            is_preserved_top[idx] = true;
            idx
        })
        .collect();

    let raw_reply_bytes = serde_json::to_string(obj).map(|s| s.len()).unwrap_or(0);
    let output_exceeds_budget = raw_reply_bytes > FOLD_MIN_REPLY_BYTES;

    // Step 2: Count foldable non-definition templates across remaining files when over budget.
    let mut fold_tpl_counts: HashMap<&str, usize> = HashMap::new();
    if output_exceeds_budget {
        for file in &files {
            if is_preserved_top[file.orig_idx] || file.is_redacted || file.has_context {
                continue;
            }
            for line in &file.lines {
                if line.is_match && line.def_strength < 2 {
                    *fold_tpl_counts.entry(line.template.as_str()).or_insert(0) += 1;
                }
            }
        }
    }

    // Pre-screen candidate buckets: require `bucket.hits >= 6` and net savings `>= max(320, folded / 2)`.
    let mut sim_kept: HashMap<&str, usize> = HashMap::new();
    let mut sim_buckets: HashMap<&str, FoldBucket> = HashMap::new();
    let mut sim_emitted: HashSet<String> = preserved_order
        .iter()
        .map(|&idx| files[idx].rel.clone())
        .collect();
    for file in &files {
        if is_preserved_top[file.orig_idx] {
            continue;
        }
        if file.is_redacted || file.has_context {
            sim_emitted.insert(file.rel.clone());
            continue;
        }
        let mut file_kept = 0usize;
        let mut per_tpl_bytes: HashMap<&str, usize> = HashMap::new();
        for line in &file.lines {
            let candidate = line.is_match
                && line.def_strength < 2
                && fold_tpl_counts
                    .get(line.template.as_str())
                    .is_some_and(|&n| n >= FOLD_MIN_TEMPLATE_HITS);
            if !candidate {
                file_kept += 1;
                continue;
            }
            let kept = sim_kept.entry(line.template.as_str()).or_insert(0);
            if *kept < FOLD_KEEP_EXAMPLES {
                *kept += 1;
                file_kept += 1;
            } else {
                let tpl = line.template.as_str();
                *per_tpl_bytes.entry(tpl).or_insert(0) += line.raw.len() + 3;
                let bucket = sim_buckets.entry(tpl).or_insert_with(|| FoldBucket {
                    tpl: tpl.to_owned(),
                    first_seen: 0,
                    hits: 0,
                    files: Vec::new(),
                    file_set: HashMap::new(),
                    folded_lines_bytes: 0,
                });
                bucket.hits += 1;
                let idx = if let Some(&pos) = bucket.file_set.get(&file.rel) {
                    pos
                } else {
                    let pos = bucket.files.len();
                    bucket.file_set.insert(file.rel.clone(), pos);
                    bucket.files.push((file.rel.clone(), Vec::new()));
                    pos
                };
                if let Some(n) = line.line_no {
                    bucket.files[idx].1.push(n);
                }
            }
        }
        if file_kept > 0 {
            sim_emitted.insert(file.rel.clone());
        } else if per_tpl_bytes.len() == 1
            && let Some((&only_tpl, _)) = per_tpl_bytes.iter().next()
            && let Some(bucket) = sim_buckets.get_mut(only_tpl)
        {
            // Entire JSON tuple `[rel, count, [...]]` disappears when zero lines remain in file.
            bucket.folded_lines_bytes += file.rel.len() + 12;
        }
        for (tpl, line_bytes) in per_tpl_bytes {
            if let Some(bucket) = sim_buckets.get_mut(tpl) {
                bucket.folded_lines_bytes += line_bytes;
            }
        }
    }

    let accepted_tpls: HashSet<String> = sim_buckets
        .into_iter()
        .filter_map(|(tpl, bucket)| {
            if (bucket.hits as usize) < FOLD_MIN_COLLAPSED_HITS {
                return None;
            }
            let fold_val = build_fold_value(&bucket, &sim_emitted);
            let fold_bytes = serde_json::to_string(&fold_val)
                .map(|s| s.len())
                .unwrap_or(0);
            let net_saved = bucket.folded_lines_bytes.saturating_sub(fold_bytes);
            let min_req = FOLD_MIN_NET_BYTES_SAVED.max(bucket.folded_lines_bytes / 2);
            (net_saved >= min_req).then(|| tpl.to_owned())
        })
        .collect();

    // Step 3: Emit top preserved files, concrete examples, and folded summary records.
    let mut out_f: Vec<Value> = Vec::with_capacity(files.len());
    let mut is_def_tuple: Vec<bool> = Vec::with_capacity(files.len());
    let mut emitted_paths: HashSet<String> = HashSet::new();

    for &idx in &preserved_order {
        let file = &files[idx];
        let rows: Vec<Value> = file
            .lines
            .iter()
            .map(|l| Value::String(l.raw.clone()))
            .collect();
        emitted_paths.insert(file.rel.clone());
        out_f.push(json!([file.rel, file.match_count, rows]));
        is_def_tuple.push(file.max_def_strength >= 2);
    }

    let mut kept_examples: HashMap<String, usize> = HashMap::new();
    let mut fold_buckets: HashMap<String, FoldBucket> = HashMap::new();
    let mut next_bucket_order = 0usize;

    for file in &files {
        if is_preserved_top[file.orig_idx] {
            continue;
        }
        if file.is_redacted || file.has_context {
            let rows: Vec<Value> = file
                .lines
                .iter()
                .map(|l| Value::String(l.raw.clone()))
                .collect();
            emitted_paths.insert(file.rel.clone());
            out_f.push(json!([file.rel, file.match_count, rows]));
            is_def_tuple.push(file.max_def_strength >= 2 || file.is_redacted);
            continue;
        }

        let mut kept_lines: Vec<Value> = Vec::new();
        for line in &file.lines {
            let foldable = line.is_match
                && line.def_strength < 2
                && accepted_tpls.contains(line.template.as_str());
            if !foldable {
                kept_lines.push(Value::String(line.raw.clone()));
                continue;
            }
            let kept = kept_examples.entry(line.template.clone()).or_insert(0);
            if *kept < FOLD_KEEP_EXAMPLES {
                *kept += 1;
                kept_lines.push(Value::String(line.raw.clone()));
            } else {
                let bucket = fold_buckets
                    .entry(line.template.clone())
                    .or_insert_with(|| {
                        let order = next_bucket_order;
                        next_bucket_order += 1;
                        FoldBucket {
                            tpl: line.template.clone(),
                            first_seen: order,
                            hits: 0,
                            files: Vec::new(),
                            file_set: HashMap::new(),
                            folded_lines_bytes: 0,
                        }
                    });
                bucket.hits += 1;
                let idx = if let Some(&pos) = bucket.file_set.get(&file.rel) {
                    pos
                } else {
                    let pos = bucket.files.len();
                    bucket.file_set.insert(file.rel.clone(), pos);
                    bucket.files.push((file.rel.clone(), Vec::new()));
                    pos
                };
                if let Some(n) = line.line_no {
                    bucket.files[idx].1.push(n);
                }
            }
        }

        if !kept_lines.is_empty() {
            emitted_paths.insert(file.rel.clone());
            out_f.push(json!([file.rel, file.match_count, kept_lines]));
            is_def_tuple.push(file.max_def_strength >= 2);
        }
    }

    let mut buckets: Vec<FoldBucket> = fold_buckets.into_values().collect();
    buckets.sort_unstable_by_key(|b| (Reverse(b.hits), b.first_seen));

    for bucket in buckets {
        out_f.push(build_fold_value(&bucket, &emitted_paths));
        is_def_tuple.push(false);
    }

    // Step 4: Shared directory trie compression across emitted non-definition file tuples.
    if let Some(prefixes) = compress_directory_trie(&mut out_f, &is_def_tuple) {
        obj.insert("p".into(), Value::Object(prefixes));
    }
    obj.insert("f".into(), Value::Array(out_f));
}

#[derive(Default)]
struct DirTrieNode {
    prefix: String,
    entry_indices: Vec<usize>,
    children: BTreeMap<String, DirTrieNode>,
}

struct TriePick {
    gain: usize,
    prefix: String,
    covered: Vec<usize>,
}

fn trie_node_gain(prefix_len: usize, file_count: usize) -> usize {
    if file_count < TRIE_MIN_FILES || prefix_len < TRIE_MIN_PREFIX_LEN {
        return 0;
    }
    let alias_len = 2; // "@0".."@7"
    let gross = file_count * prefix_len.saturating_sub(alias_len);
    let dict_cost = alias_len + prefix_len + 6;
    gross.saturating_sub(dict_cost)
}

/// Bottom-up tree DP choosing the highest-net-savings disjoint prefix set in the directory trie.
fn trie_dp_best(node: &DirTrieNode) -> (usize, Vec<TriePick>) {
    let mut children_gain = 0usize;
    let mut children_picks: Vec<TriePick> = Vec::new();
    for child in node.children.values() {
        let (g, mut picks) = trie_dp_best(child);
        children_gain += g;
        children_picks.append(&mut picks);
    }
    if node.prefix.is_empty() {
        return (children_gain, children_picks);
    }
    let self_gain = trie_node_gain(node.prefix.len(), node.entry_indices.len());
    if self_gain >= TRIE_MIN_NET_SAVINGS && self_gain > children_gain {
        return (
            self_gain,
            vec![TriePick {
                gain: self_gain,
                prefix: node.prefix.clone(),
                covered: node.entry_indices.clone(),
            }],
        );
    }
    (children_gain, children_picks)
}

/// Compresses repeated deep directory prefixes among emitted non-definition file tuples in `f`
/// using an optimal shared directory trie partition, returning the `"p"` prefix dictionary
/// (`"@0" -> "a/b/c"`) if net savings exceed the threshold.
fn compress_directory_trie(out_f: &mut [Value], protected: &[bool]) -> Option<Map<String, Value>> {
    let mut entries: Vec<(usize, String)> = Vec::new();
    for (idx, item) in out_f.iter().enumerate() {
        if let Some(rel) = item
            .as_array()
            .and_then(|a| a.first())
            .and_then(Value::as_str)
        {
            if rel.starts_with('@') {
                return None;
            }
            if !protected[idx] && (rel.contains('/') || rel.contains('\\')) {
                entries.push((idx, rel.to_owned()));
            }
        }
    }
    if entries.len() < TRIE_MIN_FILES {
        return None;
    }

    let sep = if entries
        .iter()
        .any(|(_, p)| p.contains('\\') && !p.contains('/'))
    {
        '\\'
    } else {
        '/'
    };
    let sep_str = if sep == '\\' { "\\" } else { "/" };

    let mut root = DirTrieNode::default();
    let mut all_nodes: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (entry_idx, (_, path)) in entries.iter().enumerate() {
        let parts: Vec<&str> = path.split(sep).collect();
        if parts.len() <= 1 {
            continue;
        }
        let mut cur = &mut root;
        let mut prefix = String::new();
        for comp in &parts[..parts.len() - 1] {
            if !prefix.is_empty() {
                prefix.push(sep);
            }
            prefix.push_str(comp);
            cur = cur
                .children
                .entry((*comp).to_owned())
                .or_insert_with(|| DirTrieNode {
                    prefix: prefix.clone(),
                    ..DirTrieNode::default()
                });
            cur.entry_indices.push(entry_idx);
            if prefix.len() >= TRIE_MIN_PREFIX_LEN {
                all_nodes.entry(prefix.clone()).or_default().push(entry_idx);
            }
        }
    }

    let (_, mut picks) = trie_dp_best(&root);
    picks.sort_unstable_by(|a, b| {
        (b.gain, b.prefix.len(), a.prefix.as_str()).cmp(&(
            a.gain,
            a.prefix.len(),
            b.prefix.as_str(),
        ))
    });
    picks.truncate(TRIE_MAX_PREFIXES);

    let mut assigned = vec![false; entries.len()];
    for pick in &picks {
        for &ei in &pick.covered {
            assigned[ei] = true;
        }
    }

    // Also cover any remaining uncovered siblings under a shared ancestor when profitable.
    while picks.len() < TRIE_MAX_PREFIXES {
        let mut best: Option<TriePick> = None;
        for (prefix, indices) in &all_nodes {
            let uncovered: Vec<usize> = indices
                .iter()
                .copied()
                .filter(|&ei| !assigned[ei])
                .collect();
            let gain = trie_node_gain(prefix.len(), uncovered.len());
            if gain < TRIE_MIN_NET_SAVINGS {
                continue;
            }
            let better = match &best {
                None => true,
                Some(b) => {
                    (gain, prefix.len(), Reverse(prefix.as_str()))
                        > (b.gain, b.prefix.len(), Reverse(b.prefix.as_str()))
                }
            };
            if better {
                best = Some(TriePick {
                    gain,
                    prefix: prefix.clone(),
                    covered: uncovered,
                });
            }
        }
        let Some(pick) = best else {
            break;
        };
        for &ei in &pick.covered {
            assigned[ei] = true;
        }
        picks.push(pick);
    }

    let total_gain: usize = picks.iter().map(|p| p.gain).sum();
    if picks.is_empty() || total_gain.saturating_sub(6) < TRIE_MIN_NET_SAVINGS {
        return None;
    }

    let mut dict = Map::with_capacity(picks.len());
    for (slot, pick) in picks.into_iter().enumerate() {
        let alias = format!("@{slot}");
        for ei in pick.covered {
            let (out_idx, ref orig_path) = entries[ei];
            let tail = format::rel_to(orig_path, &pick.prefix);
            let compact = if tail.is_empty() {
                alias.clone()
            } else {
                format!("{alias}{sep_str}{tail}")
            };
            if let Some(arr) = out_f[out_idx].as_array_mut() {
                arr[0] = Value::String(compact);
            }
        }
        dict.insert(alias, Value::String(pick.prefix));
    }
    Some(dict)
}

/// Expands a trie-compressed relative path (`"@0/shard.rs"`) back to its exact original relative
/// path using the reply's `"p"` prefix dictionary.
pub fn expand_trie_path(path: &str, prefixes: Option<&Map<String, Value>>) -> String {
    let Some(prefixes) = prefixes else {
        return path.to_owned();
    };
    if !path.starts_with('@') {
        return path.to_owned();
    }
    let (alias, rest) = match path.find(['/', '\\']) {
        Some(pos) => (&path[..pos], &path[pos..]),
        None => (path, ""),
    };
    match prefixes.get(alias).and_then(Value::as_str) {
        Some(prefix) => format!("{prefix}{rest}"),
        None => path.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_strings_and_integers_without_mangling_identifiers() {
        assert_eq!(
            normalize_template("    let _span = TelemetrySpan::enter(\"ledger_op_01\");  "),
            "let _span = TelemetrySpan::enter(\"*\");"
        );
        assert_eq!(
            normalize_template("emit(\"a \\\"quoted\\\" b\", 42, 0xFF_00, 100u64);"),
            "emit(\"*\", #, #, #);"
        );
        assert_eq!(
            normalize_template("span = TelemetrySpan.enter('ledger_op_99', 7)"),
            "span = TelemetrySpan.enter('*', #)"
        );
        // Rust lifetimes, type widths, and numbered identifiers stay intact.
        assert_eq!(
            normalize_template("pub fn parse_v2<'a, 'b>(x: &'a str, y: &'b u64) -> shard_01"),
            "pub fn parse_v2<'a, 'b>(x: &'a str, y: &'b u64) -> shard_01"
        );
        // Unclosed quote (clipped line) does not corrupt the rest of the line.
        assert_eq!(
            normalize_template("let msg = \"clipped 42"),
            "let msg = \"clipped #"
        );
    }

    #[test]
    fn detects_definitions_and_ignores_call_sites_comments_and_imports() {
        for def in [
            "pub struct TelemetrySpan {",
            "pub(crate) async fn enter(name: &str) -> Self {",
            "pub const fn zero() -> u64 {",
            "enum SpanKind {",
            "pub trait Tracer {",
            "const DEFAULT_SPAN: &str = \"root\";",
            "class TelemetrySpan:",
            "async def enter(name: str):",
            "export interface TelemetrySpan {",
            "impl<T> TelemetrySpan<T> {",
            "#define TELEMETRY_SPAN 1",
        ] {
            assert!(is_definition_line(def), "should be def: {def}");
        }
        for non_def in [
            "let _span = TelemetrySpan::enter(\"ledger_op\");",
            "TelemetrySpan::enter(\"ledger_op\");",
            "// fn fake_comment()",
            "/* struct fake_block */",
            "use crate::telemetry::TelemetrySpan;",
            "import TelemetrySpan from './span';",
            "from telemetry import TelemetrySpan",
        ] {
            assert!(!is_definition_line(non_def), "should NOT be def: {non_def}");
        }
    }

    #[test]
    fn skips_replies_at_or_below_eight_returned_hits() {
        let f: Vec<Value> = (1..=8)
            .map(|i| {
                json!([
                    format!("services/ledger/shards/shard_{i:02}.rs"),
                    1,
                    [format!(
                        "14:let _span = TelemetrySpan::enter(\"ledger_op_{i:02}\");"
                    )]
                ])
            })
            .collect();
        let mut reply = json!({
            "b": "/repo",
            "m": 8,
            "total_matching_files": 8,
            "us": 50,
            "f": f,
        });
        let before = reply.clone();
        fold_agent_reply(&mut reply);
        assert_eq!(reply, before);
    }

    #[test]
    fn folds_forty_sharded_call_sites_and_preserves_definitions_first() {
        let mut f: Vec<Value> = (1..=40)
            .map(|i| {
                json!([
                    format!("services/ledger/shards/shard_{i:02}.rs"),
                    1,
                    [format!(
                        "14:let _span = TelemetrySpan::enter(\"ledger_op_{i:02}\");"
                    )]
                ])
            })
            .collect();
        // Put the definition file at the very end to prove definition-first promotion.
        f.push(json!([
            "src/telemetry.rs",
            2,
            [
                "3:pub struct TelemetrySpan {",
                "10:pub fn enter(op: &str) -> TelemetrySpan {"
            ]
        ]));
        let mut reply = json!({
            "b": "/repo",
            "m": 42,
            "total_matching_files": 41,
            "us": 120,
            "f": f,
        });
        let raw_bytes = serde_json::to_string(&reply).unwrap().len();
        fold_agent_reply(&mut reply);
        let folded_bytes = serde_json::to_string(&reply).unwrap().len();

        assert_eq!(reply["m"], 42);
        assert_eq!(reply["total_matching_files"], 41);
        let out_f = reply["f"].as_array().unwrap();
        assert_eq!(out_f.len(), 4, "{reply}");
        assert_eq!(out_f[0][0], "src/telemetry.rs");
        assert_eq!(out_f[0][2][0], "3:pub struct TelemetrySpan {");
        assert_eq!(
            out_f[0][2][1],
            "10:pub fn enter(op: &str) -> TelemetrySpan {"
        );
        assert_eq!(out_f[1][0], "services/ledger/shards/shard_01.rs");
        assert_eq!(out_f[2][0], "services/ledger/shards/shard_02.rs");
        assert_eq!(
            out_f[3],
            json!({
                "fold": {
                    "tpl": "let _span = TelemetrySpan::enter(\"*\");",
                    "hits": 38,
                    "files": 38,
                    "sample_paths": [
                        "services/ledger/shards/shard_03.rs:14",
                        "services/ledger/shards/shard_40.rs:14"
                    ]
                }
            })
        );
        let reduction = 1.0 - (folded_bytes as f64 / raw_bytes as f64);
        assert!(
            reduction >= 0.80,
            "expected >= 80% byte reduction, got {:.1}% ({raw_bytes} -> {folded_bytes})",
            reduction * 100.0
        );
    }

    #[test]
    fn skips_four_hit_groups_and_low_savings_buckets_to_preserve_line_numbers() {
        let mut f: Vec<Value> = (1..=4)
            .map(|i| {
                json!([
                    format!("services/quorum/guard_{i}.rs"),
                    1,
                    [format!(
                        "{}:v.verify_quorum_sig(digest, epoch_{i});",
                        80 + i * 7
                    )]
                ])
            })
            .collect();
        // Add enough distinct hits so total hits > 8 and total bytes > FOLD_MIN_REPLY_BYTES.
        for i in 1..=10 {
            f.push(json!([
                format!("services/quorum/very_long_unique_module_path_number_{i:02}.rs"),
                1,
                [format!(
                    "12:unique_quorum_handler_{i}(epoch_state, &digest_bytes, &validator_key);"
                )]
            ]));
        }
        let mut reply = json!({
            "b": "/repo",
            "m": 14,
            "total_matching_files": 14,
            "us": 40,
            "f": f,
        });
        let before = reply.clone();
        fold_agent_reply(&mut reply);
        let serialized = serde_json::to_string(&reply).unwrap();
        assert!(
            !serialized.contains("\"fold\""),
            "4-hit group must never fold: {reply}"
        );
        // After expanding any shared directory trie prefixes, every file & line number is intact.
        let prefixes = reply.get("p").and_then(Value::as_object);
        let expanded_f: Vec<Value> = reply["f"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                let mut arr = row.as_array().unwrap().clone();
                let p = arr[0].as_str().unwrap();
                arr[0] = Value::String(expand_trie_path(p, prefixes));
                Value::Array(arr)
            })
            .collect();
        assert_eq!(Value::Array(expanded_f), before["f"]);

        // 8 hits on short lines whose collapsed savings are < 320 bytes must also stay unfolded.
        let mut f_small: Vec<Value> = (1..=8)
            .map(|i| json!([format!("q_{i}.rs"), 1, [format!("{i}:hit(\"k_{i}\");")]]))
            .collect();
        for i in 1..=12 {
            f_small.push(json!([
                format!("services/extra/unique_module_{i:02}.rs"),
                1,
                [format!("9:distinct_call_{i}(a, b, c, d);")]
            ]));
        }
        let mut small_reply = json!({
            "b": "/repo",
            "m": 20,
            "total_matching_files": 20,
            "us": 50,
            "f": f_small,
        });
        fold_agent_reply(&mut small_reply);
        assert!(
            !serde_json::to_string(&small_reply)
                .unwrap()
                .contains("\"fold\""),
            "low-savings 8-hit group should not fold: {small_reply}"
        );
    }

    #[test]
    fn compresses_shared_directory_trie_losslessly_for_distinct_hits() {
        let mut f = vec![json!(["src/audit.rs", 1, ["1:pub struct AuditContext {"]])];
        let mut orig_paths = vec!["src/audit.rs".to_owned()];
        for i in 1..=10 {
            let p = format!("services/payments/v2/region_handlers/north_america/region_{i:02}.rs");
            orig_paths.push(p.clone());
            f.push(json!([
                p,
                1,
                [format!("10:run_na_unique_{i}(AuditContext::new());")]
            ]));
        }
        for i in 1..=10 {
            let p = format!("services/payments/v2/region_handlers/europe/region_{i:02}.rs");
            orig_paths.push(p.clone());
            f.push(json!([
                p,
                1,
                [format!("10:run_eu_unique_{i}(AuditContext::new());")]
            ]));
        }
        let mut reply = json!({
            "b": "/repo",
            "m": 21,
            "total_matching_files": 21,
            "us": 80,
            "f": f,
        });
        let before_bytes = serde_json::to_string(&reply).unwrap().len();
        fold_agent_reply(&mut reply);
        let after_bytes = serde_json::to_string(&reply).unwrap().len();

        let prefixes = reply["p"].as_object().expect("trie prefix table");
        assert!(prefixes.len() >= 2, "{prefixes:?}");
        assert!(
            after_bytes < before_bytes - 500,
            "{before_bytes} -> {after_bytes}"
        );
        let mut reconstructed: Vec<String> = reply["f"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| expand_trie_path(row[0].as_str().unwrap(), Some(prefixes)))
            .collect();
        reconstructed.sort();
        orig_paths.sort();
        assert_eq!(reconstructed, orig_paths);
    }
}
