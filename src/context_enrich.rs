//! Real-repo context enrichment for agent `hyp g` replies (`EXP-W27-2`, `EXP-W28-2`, `EXP-W29-2`).
//!
//! Eliminates unnecessary follow-up `Read` / `hyp slice` turns on real repositories without
//! bloating broad searches:
//! 1. **PascalCase Type & Struct-Literal Promotion:** When searching a `PascalCase` type
//!    (`Ext4VolumeScan`) on a `per_file`-capped file, promotes `struct`/`enum`/`trait`/`type`
//!    definitions and `TypeName {` struct-literal construction sites ahead of `use` imports before
//!    `sym_fusion::bucket_and_fold` ranks files.
//! 2. **Contiguous Constant / Enum Group Unclipping:** Never clips adjacent matched lines
//!    (`<= 3` lines apart, up to `+6` extra lines per file) inside a matched constant or enum
//!    group when `per_file` was not explicitly forced by `-m`.
//! 3. **Multi-line `const` / `static` Initializer Expansion (`<= 25` lines):** When a matched
//!    `const`/`static` line opens an unclosed `[` / `{` / `(` initializer (`const FOO: [...] = [`),
//!    expands through its closing `];` / `};` / `);` while preserving exact leading indentation.
//! 4. **Pinpoint `[def]` Full-Body Expansion (`<= 45`L / `<= 32`L) & Broad Compact Type / Top-Fn
//!    Expansion:**
//!    - Narrow Pinpoint (`<= 4` matched `[def]` items across `<= 3` files): expands complete
//!      `<= 45`-line `[def]` bodies (`<= 110` enriched lines, `<= 5,200 B`) with exact leading
//!      indentation and `[La-Lb]` range headers.
//!    - Widened Multi-File Pinpoint (`<= 8` matched `[def]` items across `<= 6` files, `m <= 24`,
//!      TOON mode): expands complete `<= 32`-line `[def]` bodies when `files > 3` (`<= 45`L when
//!      `files <= 3`), staying inside `<= 110` enriched lines and `<= 5,200 B` while leaving
//!      `m <= 5` `xray_context` blocks untouched.
//!    - Broad Compact Mode (`<= 14` files, `m <= 80`, TOON mode, non-test paths): expands
//!      `struct`/`enum`/`trait` containers (`<= 16` lines) and top-level callables (`<= 18` lines)
//!      inside `<= 3,600 B`, while enclosed methods keep the `<= 12`-line cap.
//!    - High-Fanout `[def]` Rescue (`EXP-W31-2`): when `m > 80` and only `1..=2` non-test `[def]`
//!      files appear, still attaches a compact `<= 10`-line enclosing container header + field /
//!      body window inside `<= 450 B` total (`+0 B` on non-`[def]` queries).
//!
//! All safety guards from `grep::micro_source` stay active: redacted/secret files, binaries,
//! files larger than `4 MiB`, and stale/modified files are never read or expanded.

use crate::client;
use crate::format;
use crate::grep::{
    AGENT_TOKEN_BUDGET, GrepOpts, Output, agent_line_number, agent_payload, clip, micro_line,
    micro_source, wants_micro_context,
};
use crate::template_fold::is_definition_line;
use crate::tier0::Matcher;
use crate::xray_context::{
    DeclKind, Lang, classify_decl, expand_declaration, find_enclosing_header, indent_cols,
    is_comment_or_blank, is_ident_byte, skip_balanced, skip_quoted, strip_kw, strip_line_comment,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

/// Environment variable that disables real-repo context enrichment (`1` = off).
pub const ENV_NO_CONTEXT_ENRICH: &str = "HYP_NO_CONTEXT_ENRICH";

/// Maximum line distance between adjacent matched lines in a constant or enum group.
const CONTIGUOUS_MAX_GAP: usize = 3;
/// Maximum extra matched lines added per file when unclipping a constant/enum group.
const CONTIGUOUS_MAX_EXTRA_PER_FILE: usize = 6;
/// Maximum total lines (including matched declaration line) for multi-line `const`/`static`
/// initializer expansion (`const FOO = [ ... ];`).
const CONST_INIT_MAX_LINES: usize = 25;
/// Maximum multi-line `const`/`static` initializers expanded per reply.
const CONST_INIT_MAX_PER_REPLY: usize = 6;
/// Maximum `m` for attaching enclosing headers + compact bodies on non-generic enclosed methods.
const ENRICH_MAX_MATCHES_ALL_METHODS: u64 = 20;
/// Maximum `m` for attaching enclosing headers + compact bodies on generic-named callables.
const ENRICH_MAX_MATCHES_GENERIC: u64 = 64;
/// Whole callable block length ceiling for broad-query compact body expansion.
const COMPACT_BLOCK_MAX_LINES: usize = 12;
/// Maximum body lines added after a matched signature line in broad mode.
const COMPACT_BODY_MAX_EXTRA_LINES: usize = 10;
/// Maximum shown files for narrow Pinpoint `[def]` full-body expansion.
const PINPOINT_MAX_FILES: usize = 3;
/// Maximum matched `[def]` items across the reply for narrow Pinpoint `[def]` full-body expansion.
const PINPOINT_MAX_DEFS: usize = 4;
/// Maximum shown files for widened multi-file Pinpoint Mode (`EXP-W29-2`).
const PINPOINT_WIDE_MAX_FILES: usize = 6;
/// Maximum matched `[def]` items for widened multi-file Pinpoint Mode (`EXP-W29-2`).
const PINPOINT_WIDE_MAX_DEFS: usize = 8;
/// Maximum total matches `m` for widened multi-file Pinpoint Mode (`EXP-W29-2`).
const PINPOINT_WIDE_MAX_MATCHES: u64 = 24;
/// Whole `[def]` block length ceiling in narrow Pinpoint Mode (`<= 3` files).
const PINPOINT_BLOCK_MAX_LINES: usize = 45;
/// Whole `[def]` block length ceiling in widened Pinpoint Mode (`4..=6` files).
const PINPOINT_WIDE_BLOCK_MAX_LINES: usize = 32;
/// Total enriched context lines cap across the entire reply in Pinpoint Mode.
const PINPOINT_MAX_ENRICHED_LINES: usize = 110;
/// Maximum additional bytes added in Pinpoint Mode (still bounded by `token_budget`).
const PINPOINT_MAX_ADDED_BYTES: usize = 5_200;
/// Maximum shown files for broad compact type/top-fn expansion (`EXP-W29-2`).
const BROAD_EXPAND_MAX_FILES: usize = 14;
/// Maximum total matches `m` for broad compact type/top-fn expansion (`EXP-W29-2`).
const BROAD_EXPAND_MAX_MATCHES: u64 = 80;
/// Whole `struct`/`enum`/`trait` container ceiling in broad compact mode (`EXP-W29-2`).
const BROAD_CONTAINER_MAX_LINES: usize = 16;
/// Whole top-level callable ceiling in broad compact mode (`EXP-W33`, raised from 18 to 26).
const BROAD_TOP_CALLABLE_MAX_LINES: usize = 26;
/// Maximum shown files eligible for TOON File-Header X-Ray (`EXP-W33`).
const FILE_XRAY_MAX_FILES: usize = 6;
/// Minimum file line count for emitting TOON File-Header X-Ray when no inline Rust tests exist.
const FILE_XRAY_MIN_LINES: usize = 40;
/// Minimum file line count for `EXP-W34` oversized `[def]` head previews and `+-3` call-site
/// micro-context so short synthetic test fixtures stay untouched.
const OVERSIZED_PREVIEW_MIN_FILE_LINES: usize = 60;
/// Number of lines (`n ..= n + 19`) shown in an oversized `[def]` head preview (`EXP-W34`).
const OVERSIZED_PREVIEW_HEAD_LINES: usize = 20;
/// Minimum total block length eligible for an oversized `[def]` head preview (`EXP-W34`).
const OVERSIZED_PREVIEW_MIN_BLOCK_LINES: usize = 27;
/// Maximum total block length eligible for an oversized `[def]` head preview (`EXP-W34`).
const OVERSIZED_PREVIEW_MAX_BLOCK_LINES: usize = 140;
/// Maximum oversized `[def]` head previews attached per reply (`EXP-W34`).
const OVERSIZED_PREVIEW_MAX_PER_REPLY: usize = 2;
/// Maximum total bytes added by oversized `[def]` head previews across a reply (`EXP-W34`).
const OVERSIZED_PREVIEW_MAX_BYTES: usize = 1_400;
/// Maximum shown files eligible for `+-3` isolated call-site micro-context (`EXP-W34`).
const CALLSITE_CTX_MAX_FILES: usize = 5;
/// Maximum total matches `m` eligible for `+-3` isolated call-site micro-context (`EXP-W34`).
const CALLSITE_CTX_MAX_MATCHES: u64 = 32;
/// Symmetric line radius around isolated non-`[def]` call-site matches (`EXP-W34`).
const CALLSITE_CTX_RADIUS: u64 = 3;
/// Maximum isolated non-`[def]` call-site matches enriched per reply (`EXP-W34`).
const CALLSITE_CTX_MAX_SITES: usize = 4;
/// Maximum total bytes added by `+-3` call-site micro-context across a reply (`EXP-W34`).
const CALLSITE_CTX_MAX_BYTES: usize = 900;
/// Minimum source lines before attaching a 6-line `[eof]` edit anchor (`EXP-W38A`).
const EOF_TAIL_MIN_FILE_LINES: usize = 120;
/// Number of trailing lines included in an `[eof]` edit anchor (`EXP-W38A`).
const EOF_TAIL_LINES: usize = 6;
/// Maximum `[def]` files receiving an `[eof]` edit anchor per reply (`EXP-W38A`).
const EOF_TAIL_MAX_FILES: usize = 3;
/// Maximum total bytes added by `[eof]` edit anchors across a reply (`EXP-W38A`).
const EOF_TAIL_MAX_BYTES: usize = 900;
/// Maximum additional serialized bytes added by Pass 2 enrichment in broad compact mode.
const BROAD_EXPAND_MAX_ADDED_BYTES: usize = 3_600;
/// Maximum compact bodies attached per reply in broad compact mode.
const BROAD_EXPAND_MAX_BODIES_PER_REPLY: usize = 8;
/// Backward scan window for enclosing `impl`/`enum`/`trait`/`class` headers.
const MAX_BACKWARD_SCAN: usize = 80;
/// Maximum compact bodies attached per reply to guard token budget on broad queries.
const ENRICH_MAX_BODIES_PER_REPLY: usize = 6;
/// Maximum enclosing headers attached per reply.
const ENRICH_MAX_HEADERS_PER_REPLY: usize = 12;
/// Maximum additional serialized bytes added by Pass 2 enrichment per legacy broad reply.
const ENRICH_MAX_ADDED_BYTES: usize = 2_400;
/// Maximum non-test `[def]` files eligible for high-fanout (`m > 80`) rescue (`EXP-W31-2`).
const HIGH_FANOUT_MAX_DEF_FILES: usize = 2;
/// Maximum enclosing header + field/body lines attached per high-fanout `[def]` rescue hit.
const HIGH_FANOUT_DEF_MAX_LINES: usize = 10;
/// Maximum total additional serialized bytes added by high-fanout `[def]` rescue per reply.
const HIGH_FANOUT_DEF_MAX_BYTES: usize = 450;
/// Maximum promoted `struct`/`enum` or `TypeName {` sites per `per_file`-capped file.
const PASCAL_PROMOTE_PER_FILE: usize = 2;

const GENERIC_CALLABLE_NAMES: &[&str] = &[
    "as_str",
    "as_bytes",
    "as_ref",
    "as_mut",
    "as_slice",
    "new",
    "default",
    "from",
    "try_from",
    "into",
    "try_into",
    "run",
    "exec",
    "execute",
    "call",
    "apply",
    "handle",
    "process",
    "parse",
    "fmt",
    "display",
    "to_string",
    "to_str",
    "clone",
    "drop",
    "eq",
    "ne",
    "cmp",
    "partial_cmp",
    "hash",
    "next",
    "poll",
    "build",
    "init",
    "open",
    "close",
    "read",
    "write",
    "flush",
    "send",
    "recv",
    "get",
    "set",
    "len",
    "is_empty",
    "clear",
    "reset",
    "start",
    "stop",
    "update",
    "check",
    "validate",
    "verify",
    "render",
    "encode",
    "decode",
    "serialize",
    "deserialize",
    "constructor",
    "__init__",
    "__call__",
    "__str__",
    "__repr__",
    "__enter__",
    "__exit__",
    "string",
    "error",
    "servehttp",
];

fn is_enabled() -> bool {
    !std::env::var_os(ENV_NO_CONTEXT_ENRICH).is_some_and(|v| v == "1")
}

fn is_pascal_case_ident(sym: &str) -> bool {
    let b = sym.as_bytes();
    b.len() >= 2
        && b[0].is_ascii_uppercase()
        && b[1..].iter().any(u8::is_ascii_lowercase)
        && b.iter().all(|&c| is_ident_byte(c))
}

fn is_generic_callable_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    GENERIC_CALLABLE_NAMES.contains(&lower.as_str())
}

/// True when `rel` lives under a test directory (`tests/`, `.../tests/`, `test/`, `__tests__/`).
fn is_test_rel_path(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    norm.starts_with("tests/")
        || norm.contains("/tests/")
        || norm.starts_with("test/")
        || norm.contains("/test/")
        || norm.contains("/__tests__/")
}

/// True when `text` is a visibility-annotated struct field declaration (`pub field: Type,` or
/// `pub(crate) field: Type,`), excluding call sites, struct literals, and statements.
fn is_struct_field_decl_line(text: &str) -> bool {
    let trimmed = text.trim_start();
    let Some(after_pub) = trimmed.strip_prefix("pub") else {
        return false;
    };
    let rest = if after_pub.starts_with('(') {
        let Some(r) = skip_balanced(after_pub, b'(', b')') else {
            return false;
        };
        r
    } else if after_pub
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_whitespace)
    {
        after_pub.trim_start()
    } else {
        return false;
    };
    let ident_len = rest.bytes().take_while(|&b| is_ident_byte(b)).count();
    if ident_len == 0 {
        return false;
    }
    let ident = &rest[..ident_len];
    if matches!(
        ident,
        "fn" | "struct"
            | "enum"
            | "trait"
            | "type"
            | "const"
            | "static"
            | "mod"
            | "use"
            | "async"
            | "unsafe"
            | "extern"
            | "crate"
    ) {
        return false;
    }
    let after_ident = rest[ident_len..].trim_start();
    after_ident.starts_with(':') && !after_ident.starts_with("::")
}

fn is_high_fanout_def_line(text: &str) -> bool {
    is_definition_line(text) || is_struct_field_decl_line(text)
}

fn budget_bytes_for(opts: &GrepOpts) -> usize {
    (opts.token_budget.unwrap_or(AGENT_TOKEN_BUDGET) * 4) as usize
}

fn reply_payload_bytes(reply: &Value) -> usize {
    let payload = agent_payload(reply);
    serde_json::to_string(&payload).map_or(usize::MAX, |s| s.len())
}

fn reply_base(reply: &Value) -> Option<PathBuf> {
    reply["b"]
        .as_str()
        .map(|b| client::strip_verbatim_prefix(PathBuf::from(b)))
}

fn extract_pascal_query_symbols(opts: &GrepOpts) -> Vec<String> {
    let mut raw_pieces: Vec<&str> = Vec::new();
    if !opts.branch_sources.is_empty() {
        raw_pieces.extend(opts.branch_sources.iter().map(String::as_str));
    } else if !opts.patterns.is_empty() {
        raw_pieces.extend(opts.patterns.iter().map(String::as_str));
    } else if let Some(p) = opts.pattern.as_deref() {
        raw_pieces.push(p);
    }

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for piece in raw_pieces {
        for branch in piece.split('|') {
            let mut s = branch.trim();
            loop {
                let next = s
                    .strip_prefix(r"\b")
                    .or_else(|| s.strip_prefix("(?:"))
                    .or_else(|| s.strip_prefix('('))
                    .unwrap_or(s);
                let next = next
                    .strip_suffix(r"\b")
                    .or_else(|| next.strip_suffix(')'))
                    .unwrap_or(next)
                    .trim();
                if next.len() == s.len() {
                    break;
                }
                s = next;
            }
            // Also strip optional declaration prefixes (`struct Foo`, `enum Foo`).
            let token = s.split_whitespace().last().unwrap_or(s);
            let token = token.trim_end_matches(['{', '(', '<', ';', ':']);
            if is_pascal_case_ident(token) && seen.insert(token.to_owned()) {
                out.push(token.to_owned());
            }
        }
    }
    out
}

fn line_contains_symbol_word(code: &str, sym: &str, insensitive: bool) -> Vec<(usize, usize)> {
    let hb = code.as_bytes();
    let nb = sym.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i + nb.len() <= hb.len() {
        let left_ok = i == 0 || !is_ident_byte(hb[i - 1]);
        let right_ok = i + nb.len() == hb.len() || !is_ident_byte(hb[i + nb.len()]);
        if left_ok && right_ok {
            let slice = &hb[i..i + nb.len()];
            let hit = if insensitive {
                slice.eq_ignore_ascii_case(nb)
            } else {
                slice == nb
            };
            if hit {
                out.push((i, i + nb.len()));
                i += nb.len();
                continue;
            }
        }
        i += 1;
    }
    out
}

fn is_type_def_for_symbols(raw: &str, syms: &[String], insensitive: bool) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with("/*") {
        return false;
    }
    let code = strip_line_comment(trimmed, Lang::Rust).trim_end();
    for sym in syms {
        for (start, end) in line_contains_symbol_word(code, sym, insensitive) {
            let before = code[..start].trim_end();
            let after = code[end..].trim_start();
            let kw = before.split_whitespace().last().unwrap_or("");
            if matches!(
                kw,
                "struct" | "enum" | "trait" | "type" | "class" | "interface" | "union"
            ) && (after.is_empty()
                || after.starts_with(['{', '<', '(', ';', '=', ':'])
                || after.starts_with("where"))
            {
                return true;
            }
        }
    }
    false
}

fn is_struct_literal_for_symbols(raw: &str, syms: &[String], insensitive: bool) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with("/*") {
        return false;
    }
    if trimmed.starts_with("use ")
        || trimmed.starts_with("pub use ")
        || trimmed.starts_with("import ")
    {
        return false;
    }
    let code = strip_line_comment(trimmed, Lang::Rust).trim_end();
    for sym in syms {
        for (start, end) in line_contains_symbol_word(code, sym, insensitive) {
            let before = code[..start].trim_end();
            let prev_kw = before.split_whitespace().last().unwrap_or("");
            if matches!(
                prev_kw,
                "struct" | "enum" | "trait" | "impl" | "type" | "class" | "interface"
            ) {
                continue;
            }
            if before.ends_with('+') || (before.ends_with(':') && !before.ends_with("::")) {
                continue;
            }
            let mut after = code[end..].trim_start();
            if after.starts_with("::<") {
                let Some(closed) = skip_balanced(&after[2..], b'<', b'>') else {
                    continue;
                };
                after = closed;
            }
            if after.starts_with('{') {
                return true;
            }
        }
    }
    false
}

fn is_low_signal_import_or_comment(raw: &str) -> bool {
    let t = raw.trim();
    if t.starts_with("//")
        || t.starts_with("/*")
        || t.starts_with('*')
        || t.starts_with("use ")
        || t.starts_with("pub use ")
        || t.starts_with("import ")
        || t.starts_with("from ")
    {
        return true;
    }
    // Multi-line Rust `use` continuation list: `EXT4_ROOT_INO, Ext4VolumeScan,`.
    let code = strip_line_comment(t, Lang::Rust).trim();
    let Some(body) = code.strip_suffix("};").or_else(|| code.strip_suffix(',')) else {
        return false;
    };
    let mut commas = 0usize;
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
        if b == b',' {
            commas += 1;
        } else if !matches!(
            b,
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b' ' | b'\t' | b'*' | b'{' | b'}'
        ) {
            return false;
        }
        i += 1;
    }
    commas >= 1 || code.ends_with("};") || body.trim_start().starts_with("self")
}

/// Pre-pass before `sym_fusion::bucket_and_fold`: when a `PascalCase` type query hits a
/// `per_file`-capped file without yet showing its `struct`/`enum` definition or `TypeName {`
/// construction site (e.g. Tier 0 scan on `apps/hyperdrive-ext4d/src/broker.rs`), scans the file
/// safely via `micro_source` and promotes up to 2 definition/construction sites into the tuple.
pub fn promote_pascal_sites(reply: &mut Value, opts: &GrepOpts, cap: usize) {
    if !is_enabled()
        || !opts.agent
        || opts.json
        || opts.output != Output::Matches
        || opts.invert
        || opts.only_matching
        || opts.files_without_match
        || opts.quiet
        || opts.per_file.is_some()
    {
        return;
    }
    let syms = extract_pascal_query_symbols(opts);
    if syms.is_empty() {
        return;
    }
    let Some(base) = reply_base(reply) else {
        return;
    };
    let Ok(matcher) = Matcher::new(opts) else {
        return;
    };
    let insensitive = opts.case == "insensitive";
    let budget = budget_bytes_for(opts);
    let mut current_bytes = reply_payload_bytes(reply);

    let Some(tuples) = reply.get_mut("f").and_then(Value::as_array_mut) else {
        return;
    };
    for tuple in tuples.iter_mut() {
        let Some(parts) = tuple.as_array() else {
            continue;
        };
        if parts.len() != 3 {
            continue;
        }
        let match_count = parts[1].as_u64().unwrap_or(0);
        let Some(rows) = parts[2].as_array() else {
            continue;
        };
        let mut shown_lines: BTreeMap<u64, String> = BTreeMap::new();
        let mut shown_matches = 0u64;
        let mut already_has_high = false;
        for entry in rows {
            let Some(s) = entry.as_str() else {
                continue;
            };
            if let Some((n, is_match)) = agent_line_number(s) {
                if is_match {
                    shown_matches += 1;
                    let text = s.split_once(':').map_or("", |(_, t)| t);
                    if is_type_def_for_symbols(text, &syms, insensitive)
                        || is_struct_literal_for_symbols(text, &syms, insensitive)
                    {
                        already_has_high = true;
                    }
                }
                shown_lines.insert(n, s.to_owned());
            }
        }
        if already_has_high || shown_matches >= match_count {
            continue;
        }
        let Some((lines, _)) = micro_source(&base, tuple) else {
            continue;
        };
        let mut defs: Vec<(u64, String)> = Vec::new();
        let mut constructs: Vec<(u64, String)> = Vec::new();
        for (idx, line) in lines.iter().enumerate() {
            let line_no = idx as u64 + 1;
            if shown_lines.contains_key(&line_no) {
                continue;
            }
            if matcher.find_at(line, 0).is_none() {
                continue;
            }
            if is_type_def_for_symbols(line, &syms, insensitive) {
                defs.push((line_no, format!("{line_no}:{}", micro_line(line, cap))));
            } else if is_struct_literal_for_symbols(line, &syms, insensitive) {
                constructs.push((line_no, format!("{line_no}:{}", micro_line(line, cap))));
            }
            if defs.len() + constructs.len() >= PASCAL_PROMOTE_PER_FILE * 2 {
                break;
            }
        }
        let promoted: Vec<(u64, String)> = defs
            .into_iter()
            .chain(constructs)
            .take(PASCAL_PROMOTE_PER_FILE)
            .collect();
        if promoted.is_empty() {
            continue;
        }
        let mut new_map = shown_lines.clone();
        for (line_no, formatted) in promoted {
            // Prefer replacing a low-signal import/comment line when already at cap.
            if let Some((&evict_key, _)) = new_map.iter().find(|(_, s)| {
                agent_line_number(s).is_some_and(|(_, is_m)| is_m)
                    && s.split_once(':')
                        .is_some_and(|(_, txt)| is_low_signal_import_or_comment(txt))
            }) {
                let evicted_len = new_map.remove(&evict_key).map_or(0, |v| v.len() + 3);
                current_bytes = current_bytes.saturating_sub(evicted_len);
            }
            let add_len = formatted.len() + 3;
            if current_bytes + add_len <= budget {
                new_map.insert(line_no, formatted);
                current_bytes += add_len;
            }
        }
        if new_map != shown_lines
            && let Some(parts_mut) = tuple.as_array_mut()
        {
            parts_mut[2] = Value::Array(new_map.into_values().map(Value::from).collect());
        }
    }
}

/// Checks whether a header line declares an `enum` (Rust, TS/JS, C/C++, Java/Kotlin/C#/Swift, Python).
fn is_enum_header(raw: &str, lang: Lang) -> bool {
    let trimmed = raw.trim_start();
    if is_comment_or_blank(trimmed, lang) {
        return false;
    }
    if lang == Lang::Python {
        if let Some(after_class) = strip_kw(trimmed, "class")
            && let Some(open) = after_class.find('(')
            && let Some(close) = after_class[open..].find(')')
        {
            let bases = &after_class[open + 1..open + close];
            return bases.contains("Enum");
        }
        return false;
    }
    let mut s = trimmed;
    for _ in 0..5 {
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
        if let Some(rest) = strip_kw(s, "export")
            .or_else(|| strip_kw(s, "default"))
            .or_else(|| strip_kw(s, "declare"))
            .or_else(|| strip_kw(s, "const"))
            .or_else(|| strip_kw(s, "typedef"))
            .or_else(|| strip_kw(s, "public"))
            .or_else(|| strip_kw(s, "private"))
            .or_else(|| strip_kw(s, "protected"))
            .or_else(|| strip_kw(s, "internal"))
            .or_else(|| strip_kw(s, "sealed"))
        {
            s = rest;
            continue;
        }
        break;
    }
    strip_kw(s, "enum").is_some()
}

/// True when `lines[idx]` is a constant/static/#define declaration or a member inside an `enum`
/// or Go `const (...)` group.
fn is_const_or_enum_group_line(lines: &[String], idx: usize, lang: Lang) -> bool {
    let Some(raw) = lines.get(idx) else {
        return false;
    };
    if is_comment_or_blank(raw, lang) {
        return false;
    }
    let trimmed = raw.trim_start();

    // C/C++ macro constant: `#define FOO 0x1`
    if trimmed.starts_with("#define ") || trimmed.starts_with("#define\t") {
        return true;
    }

    if is_const_or_static_decl_line(raw, lang) {
        return true;
    }

    // Enum variant inside an enclosing `enum` declaration.
    if lang.is_code() && (lang != Lang::Python || indent_cols(raw) > 0) {
        if classify_decl(lines, idx, lang) == Some(DeclKind::Callable) {
            return false;
        }
        if let Some(hdr_idx) = find_enclosing_header(lines, idx, lang, true, MAX_BACKWARD_SCAN)
            && is_enum_header(&lines[hdr_idx], lang)
        {
            return true;
        }
        // Go grouped `const ( ... )` entries.
        if lang == Lang::Go && is_inside_go_const_group(lines, idx) {
            return true;
        }
    }

    false
}

fn is_inside_go_const_group(lines: &[String], idx: usize) -> bool {
    let min_idx = idx.saturating_sub(40);
    let mut depth = 0i32;
    for i in (min_idx..idx).rev() {
        let code = strip_line_comment(&lines[i], Lang::Go).trim();
        if code.is_empty() {
            continue;
        }
        for b in code.bytes().rev() {
            match b {
                b')' => depth += 1,
                b'(' => depth -= 1,
                _ => {}
            }
        }
        if depth < 0 {
            return strip_kw(code, "const").is_some();
        }
    }
    false
}

/// Extracts the declared function/method name from a `DeclKind::Callable` line.
pub(crate) fn extract_callable_name(raw: &str, lang: Lang) -> Option<&str> {
    let trimmed = raw.trim_start();
    match lang {
        Lang::Rust => {
            let mut s = trimmed;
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
                    .or_else(|| strip_kw(s, "const"))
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
                break;
            }
            let after_fn = strip_kw(s, "fn")?;
            take_leading_ident(after_fn)
        }
        Lang::Python => {
            let s = strip_kw(trimmed, "async").unwrap_or(trimmed);
            let after_def = strip_kw(s, "def")?;
            take_leading_ident(after_def)
        }
        Lang::Go => {
            let mut s = strip_kw(trimmed, "func")?;
            if s.starts_with('(') {
                s = skip_balanced(s, b'(', b')')?;
            }
            take_leading_ident(s)
        }
        Lang::TsJs => {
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
                    .or_else(|| strip_kw(s, "override"))
                    .or_else(|| strip_kw(s, "get"))
                    .or_else(|| strip_kw(s, "set"));
                if let Some(rest) = next {
                    s = rest;
                } else {
                    break;
                }
            }
            if let Some(after_fn) = strip_kw(s, "function") {
                let after_star = after_fn.strip_prefix('*').map_or(after_fn, str::trim_start);
                return take_leading_ident(after_star);
            }
            if let Some(after_bind) = strip_kw(s, "const")
                .or_else(|| strip_kw(s, "let"))
                .or_else(|| strip_kw(s, "var"))
            {
                return take_leading_ident(after_bind);
            }
            let s = s
                .strip_prefix('*')
                .or_else(|| s.strip_prefix('#'))
                .map_or(s, str::trim_start);
            take_leading_ident(s)
        }
        Lang::CCpp => {
            let code = strip_line_comment(trimmed, Lang::CCpp);
            let paren = code.find('(')?;
            let head = code[..paren].trim_end();
            let bytes = head.as_bytes();
            let mut start = bytes.len();
            while start > 0 && is_ident_byte(bytes[start - 1]) {
                start -= 1;
            }
            (start < bytes.len()).then_some(&head[start..])
        }
        Lang::BraceGeneric => {
            for kw in ["fn", "func", "function", "fun"] {
                if let Some(pos) = trimmed.find(kw) {
                    let after = &trimmed[pos..];
                    if let Some(rest) = strip_kw(after, kw) {
                        return take_leading_ident(rest);
                    }
                }
            }
            None
        }
        Lang::Plain => None,
    }
}

fn take_leading_ident(s: &str) -> Option<&str> {
    let len = s.bytes().take_while(|&b| is_ident_byte(b)).count();
    (len > 0).then_some(&s[..len])
}

/// Formats one context line while preserving exact leading indentation (expanding tabs to 4
/// spaces), clipping to `cap` characters, and neutralizing control characters.
fn preserve_indent_line(raw: &str, cap: usize) -> String {
    let trimmed_end = raw
        .trim_end_matches(['\r', '\n', ' ', '\t'])
        .replace('\t', "    ");
    format::agent_clean(&clip(trimmed_end, cap))
}

/// True when `raw` declares a `const` / `static` / `constexpr` / `final` / `SCREAMING_SNAKE`
/// binding (never `const fn`, `const enum`, `static fn`, `static class`).
fn is_const_or_static_decl_line(raw: &str, lang: Lang) -> bool {
    if is_comment_or_blank(raw, lang) {
        return false;
    }
    let trimmed = raw.trim_start();
    let mut s = trimmed;
    let mut saw_const_kw = false;
    for _ in 0..5 {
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
        if let Some(rest) = strip_kw(s, "export")
            .or_else(|| strip_kw(s, "declare"))
            .or_else(|| strip_kw(s, "public"))
            .or_else(|| strip_kw(s, "private"))
            .or_else(|| strip_kw(s, "protected"))
            .or_else(|| strip_kw(s, "internal"))
            .or_else(|| strip_kw(s, "readonly"))
            .or_else(|| strip_kw(s, "inline"))
            .or_else(|| strip_kw(s, "extern"))
        {
            s = rest;
            continue;
        }
        if let Some(rest) = strip_kw(s, "const")
            .or_else(|| strip_kw(s, "static"))
            .or_else(|| strip_kw(s, "constexpr"))
            .or_else(|| strip_kw(s, "final"))
        {
            saw_const_kw = true;
            s = rest;
            continue;
        }
        break;
    }
    if saw_const_kw {
        let is_callable_or_type = strip_kw(s, "fn").is_some()
            || strip_kw(s, "unsafe").is_some_and(|r| strip_kw(r, "fn").is_some())
            || strip_kw(s, "enum").is_some()
            || strip_kw(s, "class").is_some()
            || strip_kw(s, "struct").is_some()
            || strip_kw(s, "function").is_some();
        if !is_callable_or_type && !s.is_empty() {
            return true;
        }
    }
    // SCREAMING_SNAKE_CASE module/class constant: `PACKAGE_SUFFIXES = [` or `FOO_BAR: tuple = (`.
    let ident_len = trimmed.bytes().take_while(|&b| is_ident_byte(b)).count();
    if ident_len >= 3 {
        let ident = &trimmed[..ident_len];
        let upper_count = ident.bytes().filter(u8::is_ascii_uppercase).count();
        let all_upper_const = upper_count >= 2
            && ident
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        if all_upper_const {
            let after = trimmed[ident_len..].trim_start();
            if (after.starts_with('=') && !after.starts_with("=="))
                || (after.starts_with(':') && !after.starts_with("::"))
            {
                return true;
            }
        }
    }
    false
}

/// Finds the byte index right after the top-level assignment `=` of a `const`/`static` line
/// (ignoring `==`, `!=`, `<=`, `>=`, `=>`, and `=` inside quotes or nested delimiters).
fn find_const_rhs_start(line: &str, lang: Lang) -> Option<usize> {
    let b = line.as_bytes();
    let mut k = 0;
    let mut depth = 0i32;
    while k < b.len() {
        match b[k] {
            b'/' if lang != Lang::Python && b.get(k + 1) == Some(&b'/') => return None,
            b'#' if lang == Lang::Python => return None,
            b'"' => k = skip_quoted(b, k, b'"', true),
            b'\'' if matches!(lang, Lang::TsJs | Lang::Python) => {
                k = skip_quoted(b, k, b'\'', true);
            }
            b'`' if matches!(lang, Lang::TsJs | Lang::Go) => {
                k = skip_quoted(b, k, b'`', lang == Lang::TsJs);
            }
            b'(' | b'[' | b'{' => {
                depth += 1;
                k += 1;
            }
            b')' | b']' | b'}' => {
                depth -= 1;
                k += 1;
            }
            b'=' if depth <= 0 => {
                let prev = k.checked_sub(1).and_then(|p| b.get(p)).copied();
                let next = b.get(k + 1).copied();
                if !matches!(prev, Some(b'=' | b'!' | b'<' | b'>'))
                    && !matches!(next, Some(b'=' | b'>'))
                {
                    return Some(k + 1);
                }
                k += 1;
            }
            _ => k += 1,
        }
    }
    None
}

/// Skips a single Rust/C/Go char literal (`'x'`, `'\n'`, `'\''`) without consuming Rust lifetimes
/// like `'a` or `'static`.
fn skip_char_or_one(b: &[u8], start: usize) -> usize {
    if b.get(start + 1) == Some(&b'\\') {
        let limit = (start + 12).min(b.len());
        let mut k = start + 2;
        if k < limit {
            k += 1;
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

/// Scans `slice` updating bracket/brace/paren `depth`, tracking whether any opener appeared and
/// carrying C-style `/* ... */` block comment state across lines.
fn scan_init_delims(
    slice: &str,
    lang: Lang,
    depth: &mut i32,
    saw_open: &mut bool,
    in_block_comment: &mut bool,
) {
    let b = slice.as_bytes();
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
            b'/' if lang != Lang::Python && b.get(k + 1) == Some(&b'/') => break,
            b'/' if lang != Lang::Python && b.get(k + 1) == Some(&b'*') => {
                *in_block_comment = true;
                k += 2;
            }
            b'#' if lang == Lang::Python => break,
            b'r' if lang == Lang::Rust => {
                // Rust raw string: `r"..."` or `r#"..."#`.
                let mut h = k + 1;
                while b.get(h) == Some(&b'#') {
                    h += 1;
                }
                if b.get(h) == Some(&b'"') {
                    let hashes = h - (k + 1);
                    let mut end = h + 1;
                    while end < b.len() {
                        if b[end] == b'"'
                            && b.get(end + 1..end + 1 + hashes)
                                .is_some_and(|s| s.iter().all(|&c| c == b'#'))
                        {
                            end += 1 + hashes;
                            break;
                        }
                        end += 1;
                    }
                    k = end;
                } else {
                    k += 1;
                }
            }
            b'"' => k = skip_quoted(b, k, b'"', true),
            b'`' if matches!(lang, Lang::TsJs | Lang::Go) => {
                k = skip_quoted(b, k, b'`', lang == Lang::TsJs);
            }
            b'\'' => {
                if matches!(lang, Lang::TsJs | Lang::Python) {
                    k = skip_quoted(b, k, b'\'', true);
                } else {
                    k = skip_char_or_one(b, k);
                }
            }
            b'[' | b'{' | b'(' => {
                *depth += 1;
                *saw_open = true;
                k += 1;
            }
            b']' | b'}' | b')' => {
                *depth -= 1;
                k += 1;
            }
            _ => k += 1,
        }
    }
}

/// If `lines[start_idx]` is a `const`/`static` declaration opening an unclosed `[` / `{` / `(`
/// initializer (either on `start_idx` or immediately on `start_idx + 1` after trailing `=`),
/// returns the inclusive 0-based closing line index when it closes within `<= max_lines` total
/// lines (`CONST_INIT_MAX_LINES = 25`).
pub(crate) fn expand_multiline_const_init(
    lines: &[String],
    start_idx: usize,
    lang: Lang,
    max_lines: usize,
) -> Option<usize> {
    if max_lines <= 1 || start_idx + 1 >= lines.len() {
        return None;
    }
    let first_line = lines.get(start_idx)?;
    if !is_const_or_static_decl_line(first_line, lang) {
        return None;
    }
    let rhs_start = find_const_rhs_start(first_line, lang)?;
    let rhs = &first_line[rhs_start..];
    let mut depth = 0i32;
    let mut saw_open = false;
    let mut in_block_comment = false;
    scan_init_delims(rhs, lang, &mut depth, &mut saw_open, &mut in_block_comment);

    let limit = (start_idx + max_lines - 1).min(lines.len() - 1);
    let mut scan_start = start_idx + 1;
    if !saw_open {
        // Support `const FOO: &[&str] =\n    &[` where `[` opens on the very next line.
        let rhs_clean = if lang == Lang::Python {
            rhs.split('#').next().unwrap_or(rhs).trim()
        } else {
            strip_line_comment(rhs, lang).trim()
        };
        if !(rhs_clean.is_empty() || rhs_clean == "&" || rhs_clean == "&mut") {
            return None;
        }
        scan_init_delims(
            &lines[scan_start],
            lang,
            &mut depth,
            &mut saw_open,
            &mut in_block_comment,
        );
        if !saw_open {
            return None;
        }
        if depth <= 0 {
            return Some(scan_start);
        }
        scan_start += 1;
    } else if depth <= 0 {
        // Already closed on the same line (single-line const).
        return None;
    }

    for (i, line) in lines.iter().enumerate().take(limit + 1).skip(scan_start) {
        scan_init_delims(line, lang, &mut depth, &mut saw_open, &mut in_block_comment);
        if depth <= 0 {
            return Some(i);
        }
    }
    None
}

/// Applies real-repo context enrichment to an agent `hyp g` reply right after
/// `xray_context::add_xray_context`:
/// 1. Unclips contiguous matched lines (`<= 3` lines apart, up to `+6` lines) inside a matched
///    constant or enum group when `per_file` clipped matches and `-m` was not explicitly passed.
/// 2. Expands multi-line `const`/`static` initializers (`[`, `{`, `(` through closing `];`/`};`/
///    `);`, `<= 25` lines) preserving exact leading indentation.
/// 3. In Pinpoint Mode (`<= 4` matched `[def]` items across `<= 3` files), expands complete
///    `<= 45`-line `[def]` bodies (capped at `<= 110` enriched lines across the reply) with exact
///    leading indentation + `[La-Lb]` range headers; broad queries stay at `<= 12` lines.
pub fn enrich_agent_reply(reply: &mut Value, opts: &GrepOpts, cap: usize) {
    if !is_enabled() || !opts.agent || opts.json || !wants_micro_context(opts) {
        return;
    }
    let total_m = reply["m"].as_u64().unwrap_or(0);
    if total_m == 0 {
        return;
    }
    let Some(base) = reply_base(reply) else {
        return;
    };
    let budget = budget_bytes_for(opts);
    let mut current_bytes = reply_payload_bytes(reply);
    if current_bytes >= budget {
        return;
    }

    let matcher = if opts.per_file.is_none() {
        Matcher::new(opts).ok()
    } else {
        None
    };

    let Some(tuples_len) = reply.get("f").and_then(Value::as_array).map(Vec::len) else {
        return;
    };

    // Precompute shown match count, existing context lines, matched `[def]` item count, and
    // whether any non-test `[def]` / struct-field file appears across the reply.
    let mut shown_match_lines_total = 0usize;
    let mut existing_context_lines_total = 0usize;
    let mut matched_def_items_total = 0usize;
    let mut non_test_def_files_total = 0usize;
    if let Some(tuples_ro) = reply.get("f").and_then(Value::as_array) {
        for t in tuples_ro {
            let rel_ro = t
                .as_array()
                .and_then(|p| p.first())
                .and_then(Value::as_str)
                .unwrap_or("");
            let mut file_has_def_ro = false;
            if let Some(raw_rows) = t
                .as_array()
                .and_then(|p| p.get(2))
                .and_then(Value::as_array)
            {
                for s in raw_rows.iter().filter_map(Value::as_str) {
                    if let Some((_, is_match)) = agent_line_number(s) {
                        if is_match {
                            shown_match_lines_total += 1;
                            let text = s.split_once(':').map_or("", |(_, txt)| txt);
                            if is_definition_line(text) {
                                matched_def_items_total += 1;
                            }
                            if is_high_fanout_def_line(text) {
                                file_has_def_ro = true;
                            }
                        } else {
                            existing_context_lines_total += 1;
                        }
                    }
                }
            }
            if file_has_def_ro && !is_test_rel_path(rel_ro) {
                non_test_def_files_total += 1;
            }
        }
    }

    let is_pinpoint_narrow = tuples_len <= PINPOINT_MAX_FILES
        && (1..=PINPOINT_MAX_DEFS).contains(&matched_def_items_total);
    let is_pinpoint_wide = !is_pinpoint_narrow
        && opts.toon
        && tuples_len <= PINPOINT_WIDE_MAX_FILES
        && (1..=PINPOINT_WIDE_MAX_DEFS).contains(&matched_def_items_total)
        && total_m <= PINPOINT_WIDE_MAX_MATCHES;
    let is_pinpoint = is_pinpoint_narrow || is_pinpoint_wide;
    let pinpoint_block_max_lines = if tuples_len > PINPOINT_MAX_FILES {
        PINPOINT_WIDE_BLOCK_MAX_LINES
    } else {
        PINPOINT_BLOCK_MAX_LINES
    };
    let broad_expand_eligible = !is_pinpoint
        && opts.toon
        && tuples_len <= BROAD_EXPAND_MAX_FILES
        && total_m <= BROAD_EXPAND_MAX_MATCHES;
    let high_fanout_def_rescue = !is_pinpoint
        && !broad_expand_eligible
        && total_m > BROAD_EXPAND_MAX_MATCHES
        && non_test_def_files_total >= 1;
    let max_broad_bodies = if broad_expand_eligible {
        BROAD_EXPAND_MAX_BODIES_PER_REPLY
    } else {
        ENRICH_MAX_BODIES_PER_REPLY
    };
    let pass2_byte_cap = if is_pinpoint {
        PINPOINT_MAX_ADDED_BYTES
    } else if broad_expand_eligible {
        BROAD_EXPAND_MAX_ADDED_BYTES
    } else if high_fanout_def_rescue {
        HIGH_FANOUT_DEF_MAX_BYTES
    } else {
        ENRICH_MAX_ADDED_BYTES
    };
    let const_init_byte_ceiling = if total_m <= crate::xray_context::XRAY_MAX_MATCHES && !opts.toon
    {
        budget.min(crate::xray_context::XRAY_MAX_BYTES)
    } else {
        budget
    };

    let mut headers_added = 0usize;
    let mut bodies_added = 0usize;
    let mut const_inits_added = 0usize;
    let mut high_fanout_files_rescued = 0usize;
    let mut pinpoint_enriched_lines = existing_context_lines_total;
    let mut pass2_added_bytes = 0usize;
    let mut oversized_previews_added = 0usize;
    let mut oversized_preview_bytes = 0usize;
    let mut callsite_ctx_sites = 0usize;
    let mut callsite_ctx_bytes = 0usize;
    let mut eof_tail_files = 0usize;
    let mut eof_tail_bytes = 0usize;
    let callsite_ctx_eligible = opts.toon
        && !opts.json
        && tuples_len <= CALLSITE_CTX_MAX_FILES
        && total_m <= CALLSITE_CTX_MAX_MATCHES;
    let want_file_xray = opts.toon && !opts.json && tuples_len <= FILE_XRAY_MAX_FILES;
    let mut fxray_map = serde_json::Map::new();

    let Some(tuples) = reply.get_mut("f").and_then(Value::as_array_mut) else {
        return;
    };

    for tuple in tuples.iter_mut() {
        let Some(parts) = tuple.as_array() else {
            continue;
        };
        if parts.len() != 3 {
            continue;
        }
        let Some(rel) = parts[0].as_str().map(str::to_owned) else {
            continue;
        };
        let file_match_count = parts[1].as_u64().unwrap_or(0);
        let Some(raw_rows) = parts[2].as_array() else {
            continue;
        };
        let lang = Lang::from_rel_path(&rel);

        let mut rows: BTreeMap<u64, (bool, String)> = BTreeMap::new();
        let mut shown_match_count = 0u64;
        let mut had_context = false;
        let mut has_const_candidate = false;
        let mut file_has_def = false;
        let mut file_has_any_def = false;
        for entry in raw_rows {
            let Some(s) = entry.as_str() else {
                continue;
            };
            if let Some((n, is_match)) = agent_line_number(s) {
                if is_match {
                    shown_match_count += 1;
                    let text = s.split_once(':').map_or("", |(_, txt)| txt);
                    if is_const_or_static_decl_line(text, lang) {
                        has_const_candidate = true;
                    }
                    if is_definition_line(text.trim()) {
                        file_has_any_def = true;
                    }
                    if is_high_fanout_def_line(text) {
                        file_has_def = true;
                    }
                } else {
                    had_context = true;
                }
                rows.insert(n, (is_match, s.to_owned()));
            }
        }
        if shown_match_count == 0 {
            continue;
        }

        let need_pass1 =
            matcher.is_some() && opts.per_file.is_none() && shown_match_count < file_match_count;
        let need_const_init =
            lang.is_code() && has_const_candidate && const_inits_added < CONST_INIT_MAX_PER_REPLY;
        let xray_owns_json_small =
            total_m <= crate::xray_context::XRAY_MAX_MATCHES && had_context && !opts.toon;
        let xray_owns_wide_small =
            is_pinpoint_wide && total_m <= crate::xray_context::XRAY_MAX_MATCHES && had_context;
        let file_high_fanout_def = high_fanout_def_rescue
            && file_has_def
            && !is_test_rel_path(&rel)
            && high_fanout_files_rescued < HIGH_FANOUT_MAX_DEF_FILES;
        let want_w34_real_enrich = opts.toon
            && !opts.json
            && lang.is_code()
            && !is_test_rel_path(&rel)
            && (is_pinpoint || broad_expand_eligible || callsite_ctx_eligible);
        let need_pass2 = lang.is_code()
            && !xray_owns_json_small
            && (!xray_owns_wide_small || want_w34_real_enrich)
            && (is_pinpoint
                || file_high_fanout_def
                || want_w34_real_enrich
                || (!(total_m <= crate::xray_context::XRAY_MAX_MATCHES && had_context)
                    && (total_m <= ENRICH_MAX_MATCHES_GENERIC || broad_expand_eligible)));
        if !need_pass1 && !need_const_init && !need_pass2 && !want_file_xray {
            continue;
        }

        let Some((lines, _)) = micro_source(&base, tuple) else {
            continue;
        };
        let total_lines = lines.len();
        if want_file_xray && let Some(badge) = compute_file_xray_badge(&lines, lang) {
            fxray_map.insert(rel.clone(), Value::String(badge));
        }
        if !need_pass1 && !need_const_init && !need_pass2 {
            continue;
        }
        let mut changed = false;
        let mut range_headers: BTreeMap<u64, String> = BTreeMap::new();

        // ---- Pass 1: Unclip contiguous matched lines inside constant / enum groups ----
        if need_pass1 && let Some(ref mat) = matcher {
            let anchors: Vec<u64> = rows
                .iter()
                .filter_map(|(&n, (is_m, _))| (*is_m).then_some(n))
                .collect();
            let mut added_in_file = 0usize;
            for anchor in anchors {
                if added_in_file >= CONTIGUOUS_MAX_EXTRA_PER_FILE {
                    break;
                }
                let anchor_idx = (anchor as usize).saturating_sub(1);
                if !is_const_or_enum_group_line(&lines, anchor_idx, lang) {
                    continue;
                }
                // Chain forward up to gap <= 3.
                let mut cur = anchor as usize;
                while added_in_file < CONTIGUOUS_MAX_EXTRA_PER_FILE {
                    let max_cand = (cur + CONTIGUOUS_MAX_GAP).min(total_lines);
                    let mut next_cur = None;
                    for cand in (cur + 1)..=max_cand {
                        let cand_u64 = cand as u64;
                        if rows.get(&cand_u64).is_some_and(|(is_m, _)| *is_m) {
                            next_cur = Some(cand);
                            break;
                        }
                        if mat.find_at(&lines[cand - 1], 0).is_some()
                            && is_const_or_enum_group_line(&lines, cand - 1, lang)
                        {
                            let formatted = format!("{cand}:{}", micro_line(&lines[cand - 1], cap));
                            let delta = formatted.len() + 3;
                            if current_bytes + delta <= budget {
                                rows.insert(cand_u64, (true, formatted));
                                current_bytes += delta;
                                added_in_file += 1;
                                changed = true;
                                next_cur = Some(cand);
                                break;
                            }
                        }
                    }
                    match next_cur {
                        Some(nc) => cur = nc,
                        None => break,
                    }
                }
                // Chain backward up to gap <= 3.
                let mut cur = anchor as usize;
                while added_in_file < CONTIGUOUS_MAX_EXTRA_PER_FILE && cur > 1 {
                    let min_cand = cur.saturating_sub(CONTIGUOUS_MAX_GAP).max(1);
                    let mut prev_cur = None;
                    for cand in (min_cand..cur).rev() {
                        let cand_u64 = cand as u64;
                        if rows.get(&cand_u64).is_some_and(|(is_m, _)| *is_m) {
                            prev_cur = Some(cand);
                            break;
                        }
                        if mat.find_at(&lines[cand - 1], 0).is_some()
                            && is_const_or_enum_group_line(&lines, cand - 1, lang)
                        {
                            let formatted = format!("{cand}:{}", micro_line(&lines[cand - 1], cap));
                            let delta = formatted.len() + 3;
                            if current_bytes + delta <= budget {
                                rows.insert(cand_u64, (true, formatted));
                                current_bytes += delta;
                                added_in_file += 1;
                                changed = true;
                                prev_cur = Some(cand);
                                break;
                            }
                        }
                    }
                    match prev_cur {
                        Some(pc) => cur = pc,
                        None => break,
                    }
                }
            }
        }

        // ---- Pass 1.5 (EXP-W28-2): Multi-line `const` / `static` initializer expansion ----
        if lang.is_code() && const_inits_added < CONST_INIT_MAX_PER_REPLY {
            let hit_lines: Vec<u64> = rows
                .iter()
                .filter_map(|(&n, (is_m, _))| (*is_m).then_some(n))
                .collect();
            for n in hit_lines {
                if const_inits_added >= CONST_INIT_MAX_PER_REPLY {
                    break;
                }
                let idx = (n as usize).saturating_sub(1);
                let Some(end_idx) =
                    expand_multiline_const_init(&lines, idx, lang, CONST_INIT_MAX_LINES)
                else {
                    continue;
                };
                let end_line = end_idx as u64 + 1;
                // Skip if every line through closing `];`/`};`/`);` is already present.
                if ((n + 1)..=end_line).all(|k| rows.contains_key(&k)) {
                    continue;
                }
                let mut additions: Vec<(u64, String, bool)> = Vec::new();
                let mut delta_bytes = 0usize;
                for k in (n + 1)..=end_line {
                    if rows.get(&k).is_some_and(|(is_m, _)| *is_m) {
                        continue;
                    }
                    let formatted =
                        format!("{k}-{}", preserve_indent_line(&lines[k as usize - 1], cap));
                    let is_new = !rows.contains_key(&k);
                    let old_len = rows.get(&k).map_or(0, |(_, s)| s.len() + 3);
                    let new_len = formatted.len() + 3;
                    let added = new_len.saturating_sub(old_len);
                    delta_bytes += added;
                    additions.push((k, formatted, is_new));
                }
                if !additions.is_empty() && current_bytes + delta_bytes <= const_init_byte_ceiling {
                    for (k, formatted, is_new) in additions {
                        rows.insert(k, (false, formatted));
                        if is_new {
                            pinpoint_enriched_lines += 1;
                        }
                    }
                    current_bytes += delta_bytes;
                    const_inits_added += 1;
                    changed = true;
                }
            }
        }

        // ---- Pass 2: Pinpoint `[def]` full-body (`<= 45`L) & broad enclosing headers (`<= 12`L) ----
        if need_pass2 {
            let compact_reply = tuples_len <= 6 && shown_match_lines_total <= 12;
            let hit_lines: Vec<u64> = rows
                .iter()
                .filter_map(|(&n, (is_m, _))| (*is_m).then_some(n))
                .collect();
            let mut rescued_this_file = false;

            for n in hit_lines {
                if pass2_added_bytes >= pass2_byte_cap
                    && oversized_previews_added >= OVERSIZED_PREVIEW_MAX_PER_REPLY
                    && (!callsite_ctx_eligible || callsite_ctx_sites >= CALLSITE_CTX_MAX_SITES)
                {
                    break;
                }
                let idx = (n as usize).saturating_sub(1);
                if idx >= total_lines {
                    continue;
                }
                let in_test_file = is_test_rel_path(&rel);
                let real_toon_file = opts.toon
                    && !opts.json
                    && !in_test_file
                    && total_lines >= OVERSIZED_PREVIEW_MIN_FILE_LINES;
                let already_expanded_here = rows.get(&(n + 1)).is_some_and(|(is_m, _)| !*is_m)
                    || (n > 1 && rows.get(&(n - 1)).is_some_and(|(is_m, _)| !*is_m));
                let decl = classify_decl(&lines, idx, lang);
                let hit_indent = indent_cols(&lines[idx]);
                let enclosing_container = if decl != Some(DeclKind::Container)
                    && (lang != Lang::Python || hit_indent > 0)
                {
                    find_enclosing_header(&lines, idx, lang, true, MAX_BACKWARD_SCAN)
                } else {
                    None
                };

                // Pinpoint `[def]` full-body expansion: narrow (`<= 4` defs across `<= 3` files ->
                // `<= 45`L) and widened multi-file (`<= 8` defs across `<= 6` files, `m <= 24`,
                // TOON -> `<= 32`L when `files > 3`), capped at `<= 110` enriched lines and
                // `<= 5,200 B` with exact leading indent + `[La-Lb]` range header.
                if is_pinpoint && let Some(kind) = decl {
                    let end_idx =
                        expand_declaration(&lines, idx, lang, pinpoint_block_max_lines + 1);
                    let block_len = end_idx - idx + 1;
                    let end_line = end_idx as u64 + 1;
                    let fits_pinpoint = block_len <= pinpoint_block_max_lines && end_idx > idx;
                    if !fits_pinpoint
                        && real_toon_file
                        && kind == DeclKind::Callable
                        && oversized_previews_added < OVERSIZED_PREVIEW_MAX_PER_REPLY
                        && attach_oversized_callable_preview(
                            &lines,
                            idx,
                            n,
                            lang,
                            cap,
                            enclosing_container,
                            &mut rows,
                            &mut range_headers,
                            &mut headers_added,
                            &mut oversized_previews_added,
                            &mut oversized_preview_bytes,
                            &mut current_bytes,
                            budget,
                        )
                    {
                        changed = true;
                        continue;
                    }
                    // Upgrade truncated xray_context blocks without disturbing blocks that are
                    // already 100% present (preserves existing `m <= 5` xray/toon_sigil output).
                    let already_complete =
                        end_idx > idx && ((n + 1)..=end_line).all(|k| rows.contains_key(&k));
                    let needs_expansion = !already_complete
                        && (!already_expanded_here
                            || (fits_pinpoint && !rows.contains_key(&end_line)));

                    if needs_expansion {
                        let mut header_entry: Option<(u64, String)> = None;
                        if kind != DeclKind::Container
                            && let Some(hdr_idx) = enclosing_container
                            && headers_added < ENRICH_MAX_HEADERS_PER_REPLY
                        {
                            let hdr_line = hdr_idx as u64 + 1;
                            if !rows.contains_key(&hdr_line) {
                                header_entry = Some((
                                    hdr_line,
                                    format!(
                                        "{hdr_line}-{}",
                                        preserve_indent_line(&lines[hdr_idx], cap)
                                    ),
                                ));
                            }
                        }

                        let mut body_entries: Vec<(u64, String)> = Vec::new();
                        let mut new_lines_count = 0usize;
                        let mut body_delta_bytes = 0usize;
                        if fits_pinpoint {
                            for k in (n + 1)..=end_line {
                                if rows.get(&k).is_some_and(|(is_m, _)| *is_m) {
                                    continue;
                                }
                                let formatted = format!(
                                    "{k}-{}",
                                    preserve_indent_line(&lines[k as usize - 1], cap)
                                );
                                let old_len = rows.get(&k).map_or(0, |(_, s)| s.len() + 3);
                                let new_len = formatted.len() + 3;
                                if old_len == 0 {
                                    new_lines_count += 1;
                                }
                                body_delta_bytes += new_len.saturating_sub(old_len);
                                body_entries.push((k, formatted));
                            }
                        }

                        let range_tag =
                            (!body_entries.is_empty()).then(|| format!("0-[L{n}-L{end_line}]"));
                        let range_bytes = range_tag.as_ref().map_or(0, |s| s.len() + 3);
                        let hdr_bytes = header_entry.as_ref().map_or(0, |(_, s)| s.len() + 3);
                        let hdr_lines = usize::from(header_entry.is_some());
                        let total_new_lines = hdr_lines + new_lines_count;
                        let full_delta = hdr_bytes + body_delta_bytes + range_bytes;

                        if !body_entries.is_empty()
                            && pinpoint_enriched_lines + total_new_lines
                                <= PINPOINT_MAX_ENRICHED_LINES
                            && current_bytes + full_delta <= budget
                            && pass2_added_bytes + full_delta <= pass2_byte_cap
                        {
                            let anchor_for_tag = match header_entry {
                                Some((hdr_line, s)) => {
                                    rows.insert(hdr_line, (false, s));
                                    headers_added += 1;
                                    if hdr_line + 1 == n { hdr_line } else { n }
                                }
                                None => n,
                            };
                            for (k, s) in body_entries {
                                rows.insert(k, (false, s));
                            }
                            if let Some(tag) = range_tag {
                                range_headers.insert(anchor_for_tag, tag);
                            }
                            bodies_added += 1;
                            pinpoint_enriched_lines += total_new_lines;
                            current_bytes += full_delta;
                            pass2_added_bytes += full_delta;
                            changed = true;
                            continue;
                        } else if hdr_bytes > 0
                            && pinpoint_enriched_lines + hdr_lines <= PINPOINT_MAX_ENRICHED_LINES
                            && current_bytes + hdr_bytes <= budget
                            && pass2_added_bytes + hdr_bytes <= pass2_byte_cap
                            && let Some((hdr_line, s)) = header_entry
                        {
                            rows.insert(hdr_line, (false, s));
                            headers_added += 1;
                            pinpoint_enriched_lines += hdr_lines;
                            current_bytes += hdr_bytes;
                            pass2_added_bytes += hdr_bytes;
                            changed = true;
                            continue;
                        }
                    }
                    continue;
                }

                // High-fanout `[def]` rescue (`EXP-W31-2`): when `total_m > 80` and only `1..=2`
                // non-test `[def]` files appear, attach a compact `<= 10L` enclosing container
                // header + field/body window inside `<= 450 B` total (`+0 B` on non-`[def]` files).
                if file_high_fanout_def {
                    if already_expanded_here {
                        continue;
                    }
                    // Only rescue lines that actually declare a symbol or struct field (skipping
                    // ordinary call-site hits that happen to sit in the same `[def]` file).
                    let hit_text = rows
                        .get(&n)
                        .and_then(|(_, s)| s.split_once(':'))
                        .map_or("", |(_, txt)| txt);
                    if !is_high_fanout_def_line(hit_text) {
                        continue;
                    }
                    let mut additions: Vec<(u64, String)> = Vec::new();
                    let push_line = |line_no: u64, buf: &mut Vec<(u64, String)>| {
                        let i = (line_no as usize).saturating_sub(1);
                        if i < total_lines
                            && !rows.contains_key(&line_no)
                            && !buf.iter().any(|(k, _)| *k == line_no)
                        {
                            buf.push((
                                line_no,
                                format!("{line_no}-{}", preserve_indent_line(&lines[i], cap)),
                            ));
                        }
                    };
                    if let Some(kind) = decl {
                        if kind != DeclKind::Container
                            && let Some(hdr_idx) = enclosing_container
                        {
                            push_line(hdr_idx as u64 + 1, &mut additions);
                        }
                        let end_idx =
                            expand_declaration(&lines, idx, lang, HIGH_FANOUT_DEF_MAX_LINES + 1);
                        if end_idx > idx {
                            let max_extra =
                                HIGH_FANOUT_DEF_MAX_LINES.saturating_sub(1 + additions.len());
                            let last_line = (end_idx as u64 + 1).min(n + max_extra as u64);
                            for k in (n + 1)..=last_line {
                                push_line(k, &mut additions);
                            }
                        }
                    } else if let Some(hdr_idx) = enclosing_container {
                        let hdr_line = hdr_idx as u64 + 1;
                        let container_end =
                            expand_declaration(&lines, hdr_idx, lang, MAX_BACKWARD_SCAN) as u64 + 1;
                        push_line(hdr_line, &mut additions);
                        let win_start = n.saturating_sub(2).max(hdr_line + 1);
                        let win_end = (n + 6).min(container_end);
                        for k in win_start..=win_end {
                            if additions.len() >= HIGH_FANOUT_DEF_MAX_LINES {
                                break;
                            }
                            if k != n {
                                push_line(k, &mut additions);
                            }
                        }
                    }
                    // Commit as many lines as fit inside the strict `<= 450 B` rescue ceiling
                    // (always keeping header first, then lines in source order).
                    if !additions.is_empty() {
                        let mut committed_any = false;
                        for (k, s) in additions {
                            let delta = s.len() + 3;
                            if current_bytes + delta <= budget
                                && pass2_added_bytes + delta <= pass2_byte_cap
                            {
                                rows.insert(k, (false, s));
                                current_bytes += delta;
                                pass2_added_bytes += delta;
                                committed_any = true;
                            } else {
                                break;
                            }
                        }
                        if committed_any {
                            changed = true;
                            rescued_this_file = true;
                        }
                    }
                    continue;
                }

                // Broad mode: compact type containers (`<= 16`L) and top-level callables (`<= 26`L)
                // on non-test paths when `files <= 14 && m <= 80` (TOON), plus `EXP-W34` 20-line
                // head previews on oversized (`27..=140`L) callables and `+-3` isolated call-site
                // micro-context (`files <= 5, m <= 32`) on real (`>= 60`L) files.
                let can_try_oversized_broad = real_toon_file
                    && broad_expand_eligible
                    && decl == Some(DeclKind::Callable)
                    && oversized_previews_added < OVERSIZED_PREVIEW_MAX_PER_REPLY;
                if already_expanded_here && !can_try_oversized_broad {
                    continue;
                }

                if decl == Some(DeclKind::Container) {
                    if broad_expand_eligible && !in_test_file && bodies_added < max_broad_bodies {
                        let end_idx =
                            expand_declaration(&lines, idx, lang, BROAD_CONTAINER_MAX_LINES + 1);
                        let block_len = end_idx - idx + 1;
                        if block_len <= BROAD_CONTAINER_MAX_LINES && end_idx > idx {
                            let end_line = end_idx as u64 + 1;
                            let mut body_entries: Vec<(u64, String)> = Vec::new();
                            for k in (n + 1)..=end_line {
                                if !rows.contains_key(&k) {
                                    body_entries.push((
                                        k,
                                        format!(
                                            "{k}-{}",
                                            preserve_indent_line(&lines[k as usize - 1], cap)
                                        ),
                                    ));
                                }
                            }
                            let body_bytes: usize =
                                body_entries.iter().map(|(_, s)| s.len() + 3).sum();
                            if body_bytes > 0
                                && current_bytes + body_bytes <= budget
                                && pass2_added_bytes + body_bytes <= pass2_byte_cap
                            {
                                for (k, s) in body_entries {
                                    rows.insert(k, (false, s));
                                }
                                bodies_added += 1;
                                current_bytes += body_bytes;
                                pass2_added_bytes += body_bytes;
                                changed = true;
                            }
                        }
                    }
                    continue;
                }

                if decl == Some(DeclKind::Callable) {
                    let is_generic = extract_callable_name(&lines[idx], lang)
                        .is_some_and(is_generic_callable_name);
                    let trigger_generic = is_generic && total_m <= ENRICH_MAX_MATCHES_GENERIC;
                    let trigger_enclosed = enclosing_container.is_some()
                        && (total_m <= ENRICH_MAX_MATCHES_ALL_METHODS || compact_reply);
                    let trigger_top_fn =
                        broad_expand_eligible && !in_test_file && enclosing_container.is_none();
                    if !trigger_generic
                        && !trigger_enclosed
                        && !trigger_top_fn
                        && !can_try_oversized_broad
                    {
                        continue;
                    }
                    if already_expanded_here {
                        if can_try_oversized_broad
                            && attach_oversized_callable_preview(
                                &lines,
                                idx,
                                n,
                                lang,
                                cap,
                                enclosing_container,
                                &mut rows,
                                &mut range_headers,
                                &mut headers_added,
                                &mut oversized_previews_added,
                                &mut oversized_preview_bytes,
                                &mut current_bytes,
                                budget,
                            )
                        {
                            changed = true;
                        }
                        continue;
                    }

                    let mut header_entry: Option<(u64, String)> = None;
                    if let Some(hdr_idx) = enclosing_container
                        && headers_added < ENRICH_MAX_HEADERS_PER_REPLY
                    {
                        let hdr_line = hdr_idx as u64 + 1;
                        if !rows.contains_key(&hdr_line) {
                            header_entry = Some((
                                hdr_line,
                                format!(
                                    "{hdr_line}-{}",
                                    preserve_indent_line(&lines[hdr_idx], cap)
                                ),
                            ));
                        }
                    }

                    let (max_block_lines, max_extra_lines) = if trigger_top_fn {
                        (
                            BROAD_TOP_CALLABLE_MAX_LINES,
                            BROAD_TOP_CALLABLE_MAX_LINES - 1,
                        )
                    } else {
                        (COMPACT_BLOCK_MAX_LINES, COMPACT_BODY_MAX_EXTRA_LINES)
                    };

                    let mut body_entries: Vec<(u64, String)> = Vec::new();
                    if (trigger_generic || trigger_enclosed || trigger_top_fn)
                        && bodies_added < max_broad_bodies
                    {
                        let end_idx = expand_declaration(&lines, idx, lang, max_block_lines + 1);
                        let block_len = end_idx - idx + 1;
                        if block_len <= max_block_lines && end_idx > idx {
                            let last_body = (end_idx as u64 + 1).min(n + max_extra_lines as u64);
                            for k in (n + 1)..=last_body {
                                if !rows.contains_key(&k) {
                                    body_entries.push((
                                        k,
                                        format!(
                                            "{k}-{}",
                                            preserve_indent_line(&lines[k as usize - 1], cap)
                                        ),
                                    ));
                                }
                            }
                        }
                    }

                    if body_entries.is_empty()
                        && can_try_oversized_broad
                        && attach_oversized_callable_preview(
                            &lines,
                            idx,
                            n,
                            lang,
                            cap,
                            enclosing_container,
                            &mut rows,
                            &mut range_headers,
                            &mut headers_added,
                            &mut oversized_previews_added,
                            &mut oversized_preview_bytes,
                            &mut current_bytes,
                            budget,
                        )
                    {
                        changed = true;
                        continue;
                    }

                    let hdr_bytes = header_entry.as_ref().map_or(0, |(_, s)| s.len() + 3);
                    let body_bytes: usize = body_entries.iter().map(|(_, s)| s.len() + 3).sum();
                    let full_delta = hdr_bytes + body_bytes;

                    if full_delta > 0
                        && current_bytes + full_delta <= budget
                        && pass2_added_bytes + full_delta <= pass2_byte_cap
                    {
                        if let Some((hdr_line, s)) = header_entry {
                            rows.insert(hdr_line, (false, s));
                            headers_added += 1;
                        }
                        if !body_entries.is_empty() {
                            for (k, s) in body_entries {
                                rows.insert(k, (false, s));
                            }
                            bodies_added += 1;
                        }
                        current_bytes += full_delta;
                        pass2_added_bytes += full_delta;
                        changed = true;
                    } else if hdr_bytes > 0
                        && current_bytes + hdr_bytes <= budget
                        && pass2_added_bytes + hdr_bytes <= pass2_byte_cap
                        && let Some((hdr_line, s)) = header_entry
                    {
                        rows.insert(hdr_line, (false, s));
                        headers_added += 1;
                        current_bytes += hdr_bytes;
                        pass2_added_bytes += hdr_bytes;
                        changed = true;
                    }
                } else if total_m <= ENRICH_MAX_MATCHES_ALL_METHODS
                    && let Some(hdr_idx) = enclosing_container
                    && is_enum_header(&lines[hdr_idx], lang)
                    && headers_added < ENRICH_MAX_HEADERS_PER_REPLY
                {
                    let hdr_line = hdr_idx as u64 + 1;
                    if let std::collections::btree_map::Entry::Vacant(e) = rows.entry(hdr_line) {
                        let s =
                            format!("{hdr_line}-{}", preserve_indent_line(&lines[hdr_idx], cap));
                        let delta = s.len() + 3;
                        if current_bytes + delta <= budget
                            && pass2_added_bytes + delta <= pass2_byte_cap
                        {
                            e.insert((false, s));
                            headers_added += 1;
                            current_bytes += delta;
                            pass2_added_bytes += delta;
                            changed = true;
                        }
                    }
                } else if decl.is_none()
                    && callsite_ctx_eligible
                    && real_toon_file
                    && callsite_ctx_sites < CALLSITE_CTX_MAX_SITES
                    && attach_isolated_callsite_context(
                        &lines,
                        idx,
                        n,
                        lang,
                        cap,
                        &mut rows,
                        &mut callsite_ctx_sites,
                        &mut callsite_ctx_bytes,
                        &mut current_bytes,
                        budget,
                    )
                {
                    changed = true;
                }
            }
            if rescued_this_file {
                high_fanout_files_rescued += 1;
            }
        }

        if callsite_ctx_eligible
            && lang.is_code()
            && !is_test_rel_path(&rel)
            && file_has_any_def
            && total_lines >= EOF_TAIL_MIN_FILE_LINES
            && eof_tail_files < EOF_TAIL_MAX_FILES
            && attach_eof_tail_anchor(
                &lines,
                cap,
                &mut rows,
                &mut range_headers,
                &mut eof_tail_files,
                &mut eof_tail_bytes,
                &mut current_bytes,
                budget,
            )
        {
            changed = true;
        }

        if changed && let Some(parts_mut) = tuple.as_array_mut() {
            let mut final_rows: Vec<Value> = Vec::with_capacity(rows.len() + range_headers.len());
            for (line_no, (_, s)) in rows {
                if let Some(tag) = range_headers.remove(&line_no) {
                    final_rows.push(Value::from(tag));
                }
                final_rows.push(Value::from(s));
            }
            parts_mut[2] = Value::Array(final_rows);
        }
    }

    if !fxray_map.is_empty()
        && let Some(obj) = reply.as_object_mut()
    {
        obj.insert("_fxray".into(), Value::Object(fxray_map));
    }
}

fn is_inline_rust_tests_mod_decl(trimmed: &str) -> bool {
    let rest = trimmed
        .strip_prefix("pub(crate) ")
        .or_else(|| trimmed.strip_prefix("pub(super) "))
        .or_else(|| trimmed.strip_prefix("pub "))
        .unwrap_or(trimmed);
    let Some(after_mod) = rest.strip_prefix("mod ") else {
        return false;
    };
    let after_mod = after_mod.trim_start();
    let ident_len = after_mod.bytes().take_while(|&b| is_ident_byte(b)).count();
    if ident_len == 0 {
        return false;
    }
    let ident = &after_mod[..ident_len];
    let is_test_mod_name = ident == "tests" || ident == "test" || ident.ends_with("_tests");
    let tail = after_mod[ident_len..].trim_start();
    is_test_mod_name && tail.starts_with('{')
}

fn is_external_rust_mod_decl(trimmed: &str) -> bool {
    let rest = trimmed
        .strip_prefix("pub(crate) ")
        .or_else(|| trimmed.strip_prefix("pub(super) "))
        .or_else(|| trimmed.strip_prefix("pub "))
        .unwrap_or(trimmed);
    let Some(after_mod) = rest.strip_prefix("mod ") else {
        return false;
    };
    let code = strip_line_comment(after_mod, Lang::Rust).trim_end();
    code.ends_with(';') && !code.contains('{')
}

fn find_rust_inline_test_line(lines: &[String]) -> Option<usize> {
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        if t.is_empty() || t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') {
            continue;
        }
        if t.starts_with("#[cfg(test)]") || t.starts_with("#[cfg(all(test") {
            // Skip `#[cfg(test)] mod tests;` external submodule declarations at file top.
            let mut next_is_external_mod = false;
            for follow in lines.iter().skip(idx + 1).take(6) {
                let ft = follow.trim_start();
                if ft.is_empty()
                    || ft.starts_with("//")
                    || ft.starts_with("/*")
                    || ft.starts_with('*')
                    || ft.starts_with("#[")
                {
                    continue;
                }
                next_is_external_mod = is_external_rust_mod_decl(ft);
                break;
            }
            if !next_is_external_mod {
                return Some(idx + 1);
            }
            continue;
        }
        if is_inline_rust_tests_mod_decl(t) {
            return Some(idx + 1);
        }
    }
    None
}

fn compute_file_xray_badge(lines: &[String], lang: Lang) -> Option<String> {
    let total_lines = lines.len();
    if lang == Lang::Rust {
        let test_line = find_rust_inline_test_line(lines);
        if total_lines < FILE_XRAY_MIN_LINES && test_line.is_none() {
            return None;
        }
        return Some(match test_line {
            Some(ln) => format!("{total_lines}L, tests=L{ln}"),
            None => format!("{total_lines}L, tests=none"),
        });
    }
    if total_lines >= FILE_XRAY_MIN_LINES {
        Some(format!("{total_lines}L"))
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn attach_oversized_callable_preview(
    lines: &[String],
    idx: usize,
    n: u64,
    lang: Lang,
    cap: usize,
    enclosing_container: Option<usize>,
    rows: &mut BTreeMap<u64, (bool, String)>,
    range_headers: &mut BTreeMap<u64, String>,
    headers_added: &mut usize,
    oversized_previews_added: &mut usize,
    oversized_preview_bytes: &mut usize,
    current_bytes: &mut usize,
    budget: usize,
) -> bool {
    let full_end_idx = expand_declaration(lines, idx, lang, OVERSIZED_PREVIEW_MAX_BLOCK_LINES + 1);
    if full_end_idx <= idx {
        return false;
    }
    let full_block_len = full_end_idx - idx + 1;
    if !(OVERSIZED_PREVIEW_MIN_BLOCK_LINES..=OVERSIZED_PREVIEW_MAX_BLOCK_LINES)
        .contains(&full_block_len)
    {
        return false;
    }
    let full_end_line = full_end_idx as u64 + 1;
    let preview_end = (n + OVERSIZED_PREVIEW_HEAD_LINES as u64 - 1).min(full_end_line);
    if range_headers.contains_key(&n) {
        return false;
    }
    let mut shown_end = preview_end;
    while shown_end < full_end_line && rows.get(&(shown_end + 1)).is_some_and(|(is_m, _)| !*is_m) {
        shown_end += 1;
    }

    let mut header_entry: Option<(u64, String)> = None;
    if let Some(hdr_idx) = enclosing_container
        && *headers_added < ENRICH_MAX_HEADERS_PER_REPLY
    {
        let hdr_line = hdr_idx as u64 + 1;
        if !rows.contains_key(&hdr_line) {
            header_entry = Some((
                hdr_line,
                format!("{hdr_line}-{}", preserve_indent_line(&lines[hdr_idx], cap)),
            ));
        }
    }

    let mut preview_entries: Vec<(u64, String)> = Vec::new();
    let mut body_delta = 0usize;
    for k in (n + 1)..=shown_end {
        if rows.get(&k).is_some_and(|(is_m, _)| *is_m) {
            continue;
        }
        let formatted = format!("{k}-{}", preserve_indent_line(&lines[k as usize - 1], cap));
        let old_len = rows.get(&k).map_or(0, |(_, s)| s.len() + 3);
        let new_len = formatted.len() + 3;
        body_delta += new_len.saturating_sub(old_len);
        preview_entries.push((k, formatted));
    }
    if preview_entries.is_empty() {
        return false;
    }

    let tag = format!("0-[L{n}-L{shown_end}, ends L{full_end_line}]");
    let tag_bytes = tag.len() + 3;
    let hdr_bytes = header_entry.as_ref().map_or(0, |(_, s)| s.len() + 3);
    let total_delta = hdr_bytes + body_delta + tag_bytes;
    if *oversized_preview_bytes + total_delta > OVERSIZED_PREVIEW_MAX_BYTES
        || *current_bytes + total_delta > budget
    {
        return false;
    }

    let anchor = match header_entry {
        Some((hdr_line, s)) => {
            rows.insert(hdr_line, (false, s));
            *headers_added += 1;
            if hdr_line + 1 == n { hdr_line } else { n }
        }
        None => n,
    };
    for (k, s) in preview_entries {
        rows.insert(k, (false, s));
    }
    range_headers.insert(anchor, tag);
    *oversized_previews_added += 1;
    *oversized_preview_bytes += total_delta;
    *current_bytes += total_delta;
    true
}

fn is_import_or_module_use_line(raw: &str) -> bool {
    let t = raw.trim_start();
    t.starts_with("use ")
        || t.starts_with("pub use ")
        || t.starts_with("pub(crate) use ")
        || t.starts_with("import ")
        || t.starts_with("from ")
        || t.starts_with("#include ")
}

#[allow(clippy::too_many_arguments)]
fn attach_isolated_callsite_context(
    lines: &[String],
    idx: usize,
    n: u64,
    lang: Lang,
    cap: usize,
    rows: &mut BTreeMap<u64, (bool, String)>,
    callsite_ctx_sites: &mut usize,
    callsite_ctx_bytes: &mut usize,
    current_bytes: &mut usize,
    budget: usize,
) -> bool {
    let raw = &lines[idx];
    if is_comment_or_blank(raw, lang)
        || is_import_or_module_use_line(raw)
        || is_definition_line(raw.trim())
        || is_const_or_static_decl_line(raw, lang)
        || is_struct_field_decl_line(raw)
    {
        return false;
    }
    let start = n.saturating_sub(CALLSITE_CTX_RADIUS).max(1);
    let end = (n + CALLSITE_CTX_RADIUS).min(lines.len() as u64);
    // Must be isolated: no adjacent context and no other matched line within `+-3` lines.
    if (start..=end).any(|k| k != n && rows.contains_key(&k)) {
        return false;
    }

    let mut ctx_entries: Vec<(u64, String)> = Vec::new();
    let mut delta = 0usize;
    for k in start..=end {
        if k == n {
            continue;
        }
        let formatted = format!("{k}-{}", preserve_indent_line(&lines[k as usize - 1], cap));
        delta += formatted.len() + 3;
        ctx_entries.push((k, formatted));
    }
    if ctx_entries.is_empty()
        || *callsite_ctx_bytes + delta > CALLSITE_CTX_MAX_BYTES
        || *current_bytes + delta > budget
    {
        return false;
    }
    for (k, s) in ctx_entries {
        rows.insert(k, (false, s));
    }
    *callsite_ctx_sites += 1;
    *callsite_ctx_bytes += delta;
    *current_bytes += delta;
    true
}

#[allow(clippy::too_many_arguments)]
fn attach_eof_tail_anchor(
    lines: &[String],
    cap: usize,
    rows: &mut BTreeMap<u64, (bool, String)>,
    range_headers: &mut BTreeMap<u64, String>,
    eof_tail_files: &mut usize,
    eof_tail_bytes: &mut usize,
    current_bytes: &mut usize,
    budget: usize,
) -> bool {
    let total = lines.len();
    if total < EOF_TAIL_MIN_FILE_LINES || rows.contains_key(&(total as u64)) {
        return false;
    }
    let start_idx = total.saturating_sub(EOF_TAIL_LINES);
    let mut tail_entries: Vec<(u64, String)> = Vec::with_capacity(EOF_TAIL_LINES);
    let mut delta = 0usize;
    for (idx, raw) in lines.iter().enumerate().skip(start_idx) {
        let ln = idx as u64 + 1;
        if rows.contains_key(&ln) {
            continue;
        }
        let formatted = format!("{ln}-{}", preserve_indent_line(raw, cap));
        delta += formatted.len() + 3;
        tail_entries.push((ln, formatted));
    }
    let Some(&(first_ln, _)) = tail_entries.first() else {
        return false;
    };
    let end_ln = total as u64;
    let tag = format!("0-[L{first_ln}-L{end_ln} eof]");
    delta += tag.len() + 3;
    if *eof_tail_bytes + delta > EOF_TAIL_MAX_BYTES || *current_bytes + delta > budget {
        return false;
    }
    if first_ln > 1 && !rows.contains_key(&(first_ln - 1)) {
        range_headers.entry(first_ln).or_insert(tag);
    }
    for (ln, s) in tail_entries {
        rows.insert(ln, (false, s));
    }
    *eof_tail_files += 1;
    *eof_tail_bytes += delta;
    *current_bytes += delta;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callable_name_extraction_handles_rust_py_ts_go_c() {
        assert_eq!(
            extract_callable_name("    pub fn as_str(self) -> &'static str {", Lang::Rust),
            Some("as_str")
        );
        assert_eq!(
            extract_callable_name(
                "    pub(crate) async unsafe fn new<T>(x: T) -> Self {",
                Lang::Rust
            ),
            Some("new")
        );
        assert_eq!(
            extract_callable_name("    def __init__(self, x):", Lang::Python),
            Some("__init__")
        );
        assert_eq!(
            extract_callable_name("func (s *Srv) Run() error {", Lang::Go),
            Some("Run")
        );
        assert_eq!(
            extract_callable_name("  async parse(raw: string) {", Lang::TsJs),
            Some("parse")
        );
        assert!(is_generic_callable_name("as_str"));
        assert!(is_generic_callable_name("Run"));
        assert!(!is_generic_callable_name("six_hit_marker_1"));
    }

    #[test]
    fn pascal_query_symbol_extraction_and_const_detection() {
        let opts = GrepOpts {
            pattern: Some("Ext4VolumeScan|EXT4_SUPER_MAGIC|fn as_str".into()),
            ..GrepOpts::default()
        };
        assert_eq!(extract_pascal_query_symbols(&opts), vec!["Ext4VolumeScan"]);

        let lines: Vec<String> = vec![
            "pub const FILEID_BTRFS_WITHOUT_PARENT: i32 = 0x4d;".into(),
            "pub const fn compute() -> u32 { 1 }".into(),
            "pub enum BackendKind {".into(),
            "    BtrfsBroker,".into(),
            "    Ext4Broker,".into(),
            "}".into(),
            "    foo_call(1);".into(),
        ];
        assert!(is_const_or_enum_group_line(&lines, 0, Lang::Rust));
        assert!(!is_const_or_enum_group_line(&lines, 1, Lang::Rust));
        assert!(is_enum_header(&lines[2], Lang::Rust));
        assert!(is_const_or_enum_group_line(&lines, 3, Lang::Rust));
        assert!(is_const_or_enum_group_line(&lines, 4, Lang::Rust));
        assert!(!is_const_or_enum_group_line(&lines, 6, Lang::Rust));
    }

    #[test]
    fn multiline_const_init_expands_arrays_structs_tuples_and_ignores_comments_or_oversized() {
        let rust_arr: Vec<String> = vec![
            "const PACKAGE_SUFFIXES: [&[u8]; 6] = [".into(),
            "    b\".app\", // not a ] close".into(),
            "    b\".framework\",".into(),
            "    b\".bundle\",".into(),
            "    b\".xpc\",".into(),
            "    b\".kext\",".into(),
            "    b\".appex\",".into(),
            "];".into(),
            "pub fn after() {}".into(),
        ];
        assert_eq!(
            expand_multiline_const_init(&rust_arr, 0, Lang::Rust, CONST_INIT_MAX_LINES),
            Some(7)
        );

        // Next-line opener after trailing `=` and Rust raw string with `]` inside.
        let next_line: Vec<String> = vec![
            "pub static PATTERNS: &[&'static str] =".into(),
            "    &[".into(),
            "        r#\"[brackets]\"#,".into(),
            "        \"plain\",".into(),
            "    ];".into(),
        ];
        assert_eq!(
            expand_multiline_const_init(&next_line, 0, Lang::Rust, CONST_INIT_MAX_LINES),
            Some(4)
        );

        // Tuple `(...)` and struct `{...}` static initializers.
        let tuple_init: Vec<String> = vec![
            "pub const LIMITS: (usize, usize) = (".into(),
            "    1024,".into(),
            "    4096,".into(),
            ");".into(),
        ];
        assert_eq!(
            expand_multiline_const_init(&tuple_init, 0, Lang::Rust, CONST_INIT_MAX_LINES),
            Some(3)
        );

        // Single-line closed const returns `None`.
        let single: Vec<String> = vec![
            "pub const MAX_NAME_BYTES: usize = 1024;".into(),
            "pub const NEXT: [u8; 2] = [1, 2];".into(),
            "pub fn after() {}".into(),
        ];
        assert_eq!(
            expand_multiline_const_init(&single, 0, Lang::Rust, CONST_INIT_MAX_LINES),
            None
        );
        assert_eq!(
            expand_multiline_const_init(&single, 1, Lang::Rust, CONST_INIT_MAX_LINES),
            None
        );

        // Oversized (> 25 lines) table returns `None`.
        let mut huge: Vec<String> = vec!["pub const BIG_TABLE: &[u32] = &[".into()];
        for i in 0..30 {
            huge.push(format!("    {i},"));
        }
        huge.push("];".into());
        assert_eq!(
            expand_multiline_const_init(&huge, 0, Lang::Rust, CONST_INIT_MAX_LINES),
            None
        );

        // Python SCREAMING_SNAKE_CASE list constant and indentation preservation.
        let py_arr: Vec<String> = vec![
            "IGNORED_DIRS = [".into(),
            "    \"node_modules\", # ] in comment".into(),
            "    \".git\",".into(),
            "]".into(),
        ];
        assert_eq!(
            expand_multiline_const_init(&py_arr, 0, Lang::Python, CONST_INIT_MAX_LINES),
            Some(3)
        );
        assert_eq!(
            preserve_indent_line("    \tlet x = 1;  \n", 80),
            "        let x = 1;"
        );
        assert!(is_test_rel_path("tests/integration.rs"));
        assert!(is_test_rel_path("crates/hd/tests/foo.rs"));
        assert!(is_test_rel_path("crates\\hd\\tests\\foo.rs"));
        assert!(is_test_rel_path("web/__tests__/spec.ts"));
        assert!(!is_test_rel_path(
            "crates/hyperdrive-linux/src/btrfs_uapi.rs"
        ));
        assert!(!is_test_rel_path("src/attest_helper.rs"));
        assert!(is_struct_field_decl_line(
            "    pub verified_exclusions_only: bool,"
        ));
        assert!(is_struct_field_decl_line("pub(crate) max_items: usize,"));
        assert!(!is_struct_field_decl_line(
            "    verified_exclusions_only: true,"
        ));
        assert!(!is_struct_field_decl_line(
            "pub fn verified_exclusions_only(&self) -> bool {"
        ));
    }
}
