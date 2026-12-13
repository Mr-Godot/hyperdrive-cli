//! Column-0 Plain Factored Text (`TOON-Sigil`) wire codec for agent CLI output (`EXP-W18-3`).
//!
//! Eliminates JSON array/object punctuation and `\"` / `\\` string-escape tax in `auto_agent`
//! mode (and explicit `--toon` / `HYP_AGENT_FORMAT=toon`) while keeping explicit `-a` as compact
//! JSON for programmatic callers (`HYP_AGENT_FORMAT=json` opts out of `auto_agent` TOON).
//!
//! Wire grammar (aligned with `hyperdrive-mcp` `compact.rs` and Wave-18 BPE advisory):
//! - Column 0 contains ONLY:
//!   - `# ...` metadata headers (`# base=/abs m=4 files=4 ...`, `# p @0=...`, `# fold ...`,
//!     `# hint ...`, `# hm ...`, `# hidden:`, `# deleted:`, `# redacted-secret`, `# sum ...`,
//!     `# end`).
//!   - Relative file headers (`rel/path.rs:`, `rel/path.rs [def]:`, `rel/path.rs (12):`, or
//!     `rel/path.rs (12)` for counts, bare `rel/path.rs` for file lists). Ambiguous filenames
//!     starting with `#`, `@` (when not a trie alias), or `[0-9]+[:\-~]` are prefixed with `./`.
//!   - Column-0 code lines: `N: raw_code` (match), `N- raw_ctx` (context), or `N~ sanitized_code`
//!     (line sanitized for control/bidi characters or windowed around a long-line match).
//! - Noisy per-reply keys (`us`, `untrusted`, `tier0`, `id`, `ok`) are omitted.

use crate::tier0::REDACTED;
use serde_json::{Map, Value, json};
use std::borrow::Cow;
use std::io::{self, Write};

/// Active wire format for agent output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentFormat {
    Json,
    Toon,
}

/// Output mode override from `HYP_OUTPUT=auto|grep|toon`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HypOutputPref {
    Auto,
    Grep,
    Toon,
}

/// Parses `HYP_OUTPUT` (`auto`, `grep`, `toon`). Empty or unknown returns `None`.
pub fn parse_hyp_output(raw: Option<&str>) -> Option<HypOutputPref> {
    let val = raw?.trim();
    if val.eq_ignore_ascii_case("auto") {
        Some(HypOutputPref::Auto)
    } else if val.eq_ignore_ascii_case("grep") {
        Some(HypOutputPref::Grep)
    } else if val.eq_ignore_ascii_case("toon") {
        Some(HypOutputPref::Toon)
    } else {
        None
    }
}

/// Reads `HYP_OUTPUT` from the current process environment.
pub fn env_hyp_output() -> Option<HypOutputPref> {
    let raw = std::env::var("HYP_OUTPUT").ok();
    parse_hyp_output(raw.as_deref())
}

/// Parses `HYP_AGENT_FORMAT` (`toon`/`text`/`plain` vs `json`). Empty or unknown returns `None`.
pub fn parse_env_format(raw: Option<&str>) -> Option<AgentFormat> {
    let val = raw?.trim();
    if val.eq_ignore_ascii_case("json") {
        Some(AgentFormat::Json)
    } else if val.eq_ignore_ascii_case("toon")
        || val.eq_ignore_ascii_case("text")
        || val.eq_ignore_ascii_case("plain")
    {
        Some(AgentFormat::Toon)
    } else {
        None
    }
}

/// Reads `HYP_AGENT_FORMAT` from the current process environment.
pub fn env_agent_format() -> Option<AgentFormat> {
    let raw = std::env::var("HYP_AGENT_FORMAT").ok();
    parse_env_format(raw.as_deref())
}

/// Resolves whether TOON output should be used:
/// - Explicit `--toon` always selects TOON (unless `-j` or `--human` blocked agent mode).
/// - Inside an AI agent environment (`in_agent_env`), both implicit `auto_agent` and explicit
///   `-a` emit TOON by default unless `HYP_AGENT_FORMAT=json`.
/// - Outside an agent environment (`in_agent_env == false`), explicit `-a` stays compact JSON
///   unless `HYP_AGENT_FORMAT=toon`.
pub fn resolve_toon(
    explicit_toon: bool,
    auto_agent: bool,
    agent: bool,
    in_agent_env: bool,
    env_fmt: Option<AgentFormat>,
) -> bool {
    if explicit_toon {
        true
    } else if auto_agent || (agent && in_agent_env) {
        env_fmt != Some(AgentFormat::Json)
    } else if agent {
        env_fmt == Some(AgentFormat::Toon)
    } else {
        false
    }
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// Sanitizes control and Unicode bidi characters so untrusted file content can never inject
/// newlines, terminal escapes, or spoofed framing. Returns `(sanitized, altered)`.
pub fn sanitize_line(raw: &str) -> (Cow<'_, str>, bool) {
    if !raw.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return (Cow::Borrowed(raw), false);
    }
    let mut out = String::with_capacity(raw.len() + 8);
    for c in raw.chars() {
        if c.is_control() || is_bidi_control(c) {
            let code = c as u32;
            if code <= 0xff {
                out.push_str(&format!("\\x{code:02x}"));
            } else {
                out.push_str(&format!("\\u{{{code:04x}}}"));
            }
        } else {
            out.push(c);
        }
    }
    (Cow::Owned(out), true)
}

/// Splits an agent line `42:text`, `43-text`, or `44~text` into `(line_number, sigil, rest)`.
pub fn split_agent_line(line: &str) -> Option<(u64, char, &str)> {
    let digits = line.bytes().take_while(u8::is_ascii_digit).count();
    let n = line[..digits].parse().ok()?;
    let sep = match line.as_bytes().get(digits) {
        Some(b':') => ':',
        Some(b'-') => '-',
        Some(b'~') => '~',
        _ => return None,
    };
    Some((n, sep, &line[digits + 1..]))
}

fn is_trie_alias_path(rel: &str, prefixes: Option<&Map<String, Value>>) -> bool {
    let Some(prefixes) = prefixes else {
        return false;
    };
    if !rel.starts_with('@') {
        return false;
    }
    let alias = match rel.find(['/', '\\']) {
        Some(pos) => &rel[..pos],
        None => rel,
    };
    prefixes.contains_key(alias)
}

/// Escapes ambiguous relative paths (starting with `#`, literal `@`, or `[0-9]+[:\-~]`) with `./`
/// and neutralizes any control/bidi characters.
pub fn safe_rel<'a>(rel: &'a str, prefixes: Option<&Map<String, Value>>) -> Cow<'a, str> {
    let (clean, _) = sanitize_line(rel);
    let needs_prefix = clean.starts_with('#')
        || (clean.starts_with('@') && !is_trie_alias_path(&clean, prefixes))
        || split_agent_line(&clean).is_some();
    if needs_prefix {
        Cow::Owned(format!("./{clean}"))
    } else {
        clean
    }
}

/// Sanitizes a pre-joined TSV row (`rel\tsize\tage`), preserving `\t` column separators while
/// escaping unsafe controls/bidi and `./`-prefixing ambiguous leading paths.
fn safe_tsv_row(raw: &str) -> Cow<'_, str> {
    let bad = |c: char| (c.is_control() && c != '\t') || is_bidi_control(c);
    let clean: Cow<'_, str> = if !raw.chars().any(bad) {
        Cow::Borrowed(raw)
    } else {
        let mut out = String::with_capacity(raw.len() + 8);
        for c in raw.chars() {
            if bad(c) {
                let code = c as u32;
                if code <= 0xff {
                    out.push_str(&format!("\\x{code:02x}"));
                } else {
                    out.push_str(&format!("\\u{{{code:04x}}}"));
                }
            } else {
                out.push(c);
            }
        }
        Cow::Owned(out)
    };
    let head = clean.split('\t').next().unwrap_or("");
    if head.starts_with(['#', '@']) || split_agent_line(head).is_some() {
        Cow::Owned(format!("./{clean}"))
    } else {
        clean
    }
}

/// Renders a header scalar value: unquoted plain word when unambiguous, else compact JSON.
fn header_value(v: &Value) -> String {
    match v {
        Value::String(s) => {
            let (clean, _) = sanitize_line(s);
            if !clean.is_empty()
                && !clean.starts_with(['"', '{', '['])
                && !clean.chars().any(|c| c.is_whitespace() || c == '=')
                && !matches!(clean.as_ref(), "true" | "false" | "null")
                && clean.parse::<f64>().is_err()
            {
                clean.into_owned()
            } else {
                Value::String(clean.into_owned()).to_string()
            }
        }
        other => other.to_string(),
    }
}

/// Builds a `# [base=...] [k=v ...]` header line, omitting noisy per-reply keys (`us`,
/// `untrusted`, `tier0`, `id`, `ok`) and keys handled as structured body lines (`skip`).
fn render_header(obj: &Map<String, Value>, order: &[(&str, &str)], skip: &[&str]) -> String {
    let mut out = String::from("#");
    let mut push = |name: &str, v: &Value| {
        out.push(' ');
        out.push_str(name);
        if *v != Value::Bool(true) {
            out.push('=');
            out.push_str(&header_value(v));
        }
    };
    if let Some(b) = obj
        .get("b")
        .filter(|b| b.as_str().is_some_and(|s| !s.is_empty()))
    {
        push("base", b);
    }
    for (key, name) in order {
        if let Some(v) = obj.get(*key) {
            push(name, v);
        }
    }
    for (key, v) in obj {
        let known = order.iter().any(|(k, _)| *k == key.as_str()) || skip.contains(&key.as_str());
        if !known
            && !matches!(
                key.as_str(),
                "b" | "us" | "untrusted" | "tier0" | "id" | "ok" | "_fxray"
            )
        {
            push(key, v);
        }
    }
    out
}

fn push_heatmap(out: &mut String, hm: Option<&Value>) {
    for row in hm.and_then(Value::as_array).into_iter().flatten() {
        let Some(parts) = row.as_array() else {
            continue;
        };
        let dir = parts.first().and_then(Value::as_str).unwrap_or_default();
        let dir = if dir.is_empty() { "." } else { dir };
        let (dir_clean, _) = sanitize_line(dir);
        let nums: Vec<String> = parts
            .get(1..)
            .unwrap_or_default()
            .iter()
            .map(Value::to_string)
            .collect();
        out.push_str(&format!("\n# hm {dir_clean} {}", nums.join("/")));
    }
}

fn push_file_entries(
    out: &mut String,
    entries: &[Value],
    prefixes: Option<&Map<String, Value>>,
    fxray: Option<&Map<String, Value>>,
) {
    for item in entries {
        out.push('\n');
        match item {
            Value::String(rel) => out.push_str(&safe_rel(rel, prefixes)),
            Value::Object(map) if map.get("fold").is_some() => {
                let fold = &map["fold"];
                let hits = fold["hits"].as_u64().unwrap_or(0);
                let files = fold["files"].as_u64().unwrap_or(0);
                let samples: Vec<String> = fold["sample_paths"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(|p| sanitize_line(p).0.into_owned())
                    .collect();
                let tpl = fold["tpl"].as_str().unwrap_or_default();
                let (tpl_clean, _) = sanitize_line(tpl);
                out.push_str(&format!(
                    "# fold hits={hits} files={files} samples={} tpl={tpl_clean}",
                    samples.join(",")
                ));
            }
            Value::Array(parts) if parts.len() >= 2 && parts[0].is_string() => {
                let raw_part0 = parts[0].as_str().unwrap_or_default();
                let rel = safe_rel(raw_part0, prefixes);
                let lines = parts.get(2).and_then(Value::as_array);
                let mut shown_matches = 0u64;
                let mut has_def = false;
                if let Some(ls) = lines {
                    for l in ls {
                        if let Some(s) = l.as_str()
                            && let Some((_, sep, text)) = split_agent_line(s)
                            && sep != '-'
                        {
                            shown_matches += 1;
                            if crate::template_fold::is_definition_line(text) {
                                has_def = true;
                            }
                        }
                    }
                }
                let xray = fxray.and_then(|m| {
                    m.get(raw_part0)
                        .or_else(|| {
                            let expanded =
                                crate::template_fold::expand_trie_path(raw_part0, prefixes);
                            m.get(&expanded)
                        })
                        .and_then(Value::as_str)
                });
                out.push_str(&rel);
                match (has_def, xray) {
                    (true, Some(xr)) => out.push_str(&format!(" [def, {xr}]")),
                    (true, None) => out.push_str(" [def]"),
                    (false, Some(xr)) => out.push_str(&format!(" [{xr}]")),
                    (false, None) => {}
                }
                if lines.is_none() || parts[1].as_u64() != Some(shown_matches) {
                    out.push_str(&format!(" ({})", parts[1]));
                }
                if let Some(lines) = lines {
                    out.push(':');
                    for l in lines {
                        out.push('\n');
                        match l.as_str() {
                            Some(s) if s == REDACTED => out.push_str("# redacted-secret"),
                            Some(s) => match split_agent_line(s) {
                                Some((num, sep, rest)) => {
                                    let (clean, altered) = sanitize_line(rest);
                                    let sigil = if altered { '~' } else { sep };
                                    if clean.is_empty() {
                                        out.push_str(&format!("{num}{sigil}"));
                                    } else {
                                        out.push_str(&format!("{num}{sigil} {clean}"));
                                    }
                                }
                                None => {
                                    let (clean, _) = sanitize_line(s);
                                    out.push_str(&format!("# {clean}"));
                                }
                            },
                            None => out.push_str(&format!("# {l}")),
                        }
                    }
                }
            }
            other => out.push_str(&format!("# {other}")),
        }
    }
}

/// Renders an agent `grep` reply as Column-0 Plain Factored Text terminated by `# end`.
pub fn grep_text(reply: &Value) -> String {
    let obj = reply.as_object().cloned().unwrap_or_default();
    let prefixes = obj.get("p").and_then(Value::as_object);
    let inline_cert = crate::epistemic_cert::format_inline_toon_cert(reply);
    let cert_has_artifacts = inline_cert
        .as_deref()
        .is_some_and(|c| c.contains("artifacts=out(+"));
    let cert_has_hid = inline_cert
        .as_deref()
        .is_some_and(|c| c.split_whitespace().any(|t| t.starts_with("hid=")));

    let mut skip = vec![
        "f",
        "f_omitted",
        "hm",
        "p",
        "hint",
        "cert",
        "hidden_files",
        "hidden_complete",
        "callees",
        "refs",
        "refs_summary",
        "inline_defs",
        "inline_rule",
        "vis_files",
        "hid_files",
        "redacted_files",
    ];
    if cert_has_artifacts {
        skip.push("filtered_artifacts");
    }
    if cert_has_hid {
        skip.push("hid");
    }

    let order: Vec<(&str, &str)> = [
        ("m", "m"),
        ("total_matching_files", "files"),
        ("bytes", "bytes"),
        ("s", "scope"),
        ("trunc", "trunc"),
        ("cov", "cov"),
        ("sr", "sr"),
        ("exact", "exact"),
        ("verified_zero", "verified_zero"),
        ("definitions", "defs"),
        ("exts", "exts"),
        ("hid", "hid"),
        ("rescued", "rescued"),
        ("rescued_pattern", "rescued_pattern"),
        ("ci_matches", "ci_matches"),
        ("hidden_matches", "hidden_matches"),
        ("imports_omitted", "imports_omitted"),
        ("comments_omitted", "comments_omitted"),
        ("filtered_artifacts", "filtered_artifacts"),
        ("xref", "xref"),
    ]
    .into_iter()
    .filter(|(k, _)| !skip.contains(k))
    .collect();

    let mut out = render_header(&obj, &order, &skip);

    if let Some(cert_inline) = inline_cert {
        out.push(' ');
        out.push_str(&cert_inline);
    }

    if let Some(p_map) = prefixes
        && !p_map.is_empty()
    {
        out.push_str("\n# p");
        for (alias, dir) in p_map {
            let val = header_value(dir);
            out.push_str(&format!(" {alias}={val}"));
        }
    }

    for (key, tag) in [
        ("vis_files", "vis"),
        ("hid_files", "hid"),
        ("redacted_files", "redacted"),
    ] {
        if let Some(arr) = obj.get(key).and_then(Value::as_array)
            && !arr.is_empty()
        {
            let items: Vec<String> = arr
                .iter()
                .filter_map(Value::as_str)
                .map(|s| sanitize_line(s).0.into_owned())
                .collect();
            out.push_str(&format!("\n# {tag} {}", items.join(",")));
        }
    }

    let fxray = obj.get("_fxray").and_then(Value::as_object);
    if let Some(entries) = obj.get("f").and_then(Value::as_array) {
        push_file_entries(&mut out, entries, prefixes, fxray);
    }

    if let Some(hidden) = obj
        .get("hidden_files")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        out.push_str("\n# hidden:");
        push_file_entries(&mut out, hidden, None, None);
    }

    if let Some(callees) = obj
        .get("callees")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        out.push_str("\n# callees:");
        for entry in callees {
            out.push('\n');
            if let Some(arr) = entry.as_array()
                && arr.len() >= 3
                && let (Some(path), Some(line), Some(code)) =
                    (arr[0].as_str(), arr[1].as_u64(), arr[2].as_str())
            {
                let (p, _) = sanitize_line(path);
                let (c, _) = sanitize_line(code);
                out.push_str(&format!("{p}:{line}: {c}"));
            } else {
                out.push_str(&format!("# {entry}"));
            }
        }
    }

    let refs_summary = obj
        .get("refs_summary")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let refs_arr = obj
        .get("refs")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty());
    if refs_summary.is_some() || refs_arr.is_some() {
        out.push_str("\n# refs:");
        if let Some(summary) = refs_summary {
            let (clean, _) = sanitize_line(summary);
            out.push(' ');
            out.push_str(&clean);
        }
        for entry in refs_arr.into_iter().flatten() {
            out.push('\n');
            if let Some(arr) = entry.as_array()
                && arr.len() >= 3
                && let (Some(path), Some(line), Some(code)) =
                    (arr[0].as_str(), arr[1].as_u64(), arr[2].as_str())
            {
                let (p, _) = sanitize_line(path);
                let (c, _) = sanitize_line(code);
                out.push_str(&format!("{p}:{line}: {c}"));
            } else {
                out.push_str(&format!("# {entry}"));
            }
        }
    }

    if let Some(inline_defs) = obj
        .get("inline_defs")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        let rule = obj
            .get("inline_rule")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("def");
        let (clean_rule, _) = sanitize_line(rule);
        out.push_str(&format!("\n# inline next-hop:{clean_rule}"));
        for entry in inline_defs {
            out.push('\n');
            if let Some(arr) = entry.as_array()
                && arr.len() >= 3
                && let (Some(path), Some(line), Some(code)) =
                    (arr[0].as_str(), arr[1].as_u64(), arr[2].as_str())
            {
                let (p, _) = sanitize_line(path);
                let (c, _) = sanitize_line(code);
                out.push_str(&format!("{p}:{line}: {c}"));
            } else {
                out.push_str(&format!("# {entry}"));
            }
        }
    }

    push_heatmap(&mut out, obj.get("hm"));

    let hidden_complete = obj.get("hidden_complete").and_then(Value::as_bool) == Some(true);
    if let Some(hint) = obj.get("hint").and_then(Value::as_str)
        && !hint.is_empty()
        && !(hidden_complete && hint.contains("add -."))
    {
        let (clean, _) = sanitize_line(hint);
        out.push_str(&format!("\n# hint {clean}"));
    }

    // Uncollapsed `-c` (`1..=8` files, or `--full-counts` / `-N`): emit a self-sufficient
    // summary footer directly above `# end` so `| tail -5` / `| tail -2` always retain exact
    // `base=`, `m=`, and `files=` without changing `# end` framing (`EXP-W24-4`).
    if let Some(entries) = obj.get("f").and_then(Value::as_array)
        && !entries.is_empty()
        && entries.iter().all(|e| {
            e.as_array()
                .is_some_and(|a| a.len() == 2 && a[0].is_string())
        })
    {
        let m = obj.get("m").and_then(Value::as_u64).unwrap_or(0);
        let files = obj
            .get("total_matching_files")
            .and_then(Value::as_u64)
            .unwrap_or(entries.len() as u64);
        out.push_str("\n# total");
        if let Some(s) = obj
            .get("s")
            .filter(|v| v.as_str().is_some_and(|st| !st.is_empty()))
        {
            out.push_str(&format!(" scope={}", header_value(s)));
        } else if let Some(b) = obj
            .get("b")
            .filter(|v| v.as_str().is_some_and(|st| !st.is_empty()))
        {
            out.push_str(&format!(" base={}", header_value(b)));
        }
        out.push_str(&format!(" m={m} files={files}"));
    }

    out.push_str("\n# end");
    out
}

/// Multi-scope grep totals line in TOON mode.
pub fn grep_sum_line(matches: u64, files: u64) -> String {
    grep_sum_line_with_bytes(matches, files, None)
}

/// Multi-scope grep totals line in TOON mode, with optional exact `--sizes` total bytes.
pub fn grep_sum_line_with_bytes(matches: u64, files: u64, bytes: Option<u64>) -> String {
    match bytes {
        Some(b) => format!("# sum m={matches} files={files} bytes={b}"),
        None => format!("# sum m={matches} files={files}"),
    }
}

/// Renders an agent `find` payload (`format::agent_find_payload`) as Column-0 Plain Text.
pub fn find_text(payload: &Value) -> String {
    let obj = payload.as_object().cloned().unwrap_or_default();
    let mut out = render_header(
        &obj,
        &[("trunc", "trunc"), ("cov", "cov"), ("next", "next")],
        &["h", "hm"],
    );
    for h in obj.get("h").and_then(Value::as_array).into_iter().flatten() {
        out.push('\n');
        out.push_str(&safe_tsv_row(h.as_str().unwrap_or_default()));
    }
    if let Some(inline_defs) = obj
        .get("inline_defs")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        let rule = obj
            .get("inline_rule")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("def");
        let (clean_rule, _) = sanitize_line(rule);
        out.push_str(&format!("\n# inline next-hop:{clean_rule}"));
        for entry in inline_defs {
            out.push('\n');
            if let Some(arr) = entry.as_array()
                && arr.len() >= 3
                && let (Some(path), Some(line), Some(code)) =
                    (arr[0].as_str(), arr[1].as_u64(), arr[2].as_str())
            {
                let (p, _) = sanitize_line(path);
                let (c, _) = sanitize_line(code);
                out.push_str(&format!("{p}:{line}: {c}"));
            } else {
                out.push_str(&format!("# {entry}"));
            }
        }
    }

    push_heatmap(&mut out, obj.get("hm"));
    out.push_str("\n# end");
    out
}

/// Renders an agent `recent` payload (`format::agent_recent_payload`) as Column-0 Plain Text.
pub fn recent_text(payload: &Value) -> String {
    let obj = payload.as_object().cloned().unwrap_or_default();
    let mut out = render_header(&obj, &[("trunc", "trunc"), ("cov", "cov")], &["m", "d"]);
    for h in obj.get("m").and_then(Value::as_array).into_iter().flatten() {
        out.push('\n');
        out.push_str(&safe_tsv_row(h.as_str().unwrap_or_default()));
    }
    if let Some(d) = obj
        .get("d")
        .and_then(Value::as_array)
        .filter(|d| !d.is_empty())
    {
        out.push_str("\n# deleted:");
        for h in d {
            out.push('\n');
            out.push_str(&safe_tsv_row(h.as_str().unwrap_or_default()));
        }
    }
    out.push_str("\n# end");
    out
}

fn push_sizes_row(out: &mut String, row: &Value) {
    let Some(parts) = row.as_array() else {
        return;
    };
    let raw_rel = parts.first().and_then(Value::as_str).unwrap_or_default();
    let display_rel = if raw_rel.is_empty() { "." } else { raw_rel };
    let rel = safe_rel(display_rel, None);
    out.push('\n');
    if parts.get(1).and_then(Value::as_str) == Some("err") {
        let err = parts.get(2).and_then(Value::as_str).unwrap_or("error");
        let (err_clean, _) = sanitize_line(err);
        out.push_str(&format!("{rel}\terr\t{err_clean}"));
    } else {
        let sz = match parts.get(1) {
            Some(Value::String(s)) => s.clone(),
            Some(v) => v.to_string(),
            None => "0".to_owned(),
        };
        let files = parts.get(2).and_then(Value::as_u64).unwrap_or(0);
        let dirs = parts.get(3).and_then(Value::as_u64).unwrap_or(0);
        out.push_str(&format!("{rel}\t{sz}\t{files}\t{dirs}"));
    }
}

/// Renders an agent `sizes` payload (`format::agent_sizes_payload_with`) as Column-0 Plain Text.
pub fn sizes_text(payload: &Value) -> String {
    let obj = payload.as_object().cloned().unwrap_or_default();
    let mut out = render_header(
        &obj,
        &[("cov", "cov")],
        &[
            "f",
            "top_subdirs",
            "top_subdirs_depth",
            "top_subdirs_total",
            "top_subdirs_excluded_files",
            "top_subdirs_excluded_bytes",
        ],
    );
    out.push_str("\n# path\tbytes\tfiles\tdirs");
    for row in obj.get("f").and_then(Value::as_array).into_iter().flatten() {
        push_sizes_row(&mut out, row);
    }
    if let Some(subs) = obj
        .get("top_subdirs")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        let depth = obj
            .get("top_subdirs_depth")
            .and_then(Value::as_u64)
            .unwrap_or(1);
        let total = obj
            .get("top_subdirs_total")
            .and_then(Value::as_u64)
            .unwrap_or(subs.len() as u64);
        let art_tag = match (
            obj.get("top_subdirs_excluded_files")
                .and_then(Value::as_u64),
            obj.get("top_subdirs_excluded_bytes")
                .and_then(Value::as_u64),
        ) {
            (Some(ef), Some(eb)) if ef > 0 || eb > 0 => {
                format!("artifacts=out(excluded={ef}f,{eb}B)")
            }
            _ => "artifacts=out".to_owned(),
        };
        out.push_str(&format!(
            "\n# top_subdirs depth={depth} {art_tag} shown={}/{total}",
            subs.len()
        ));
        for row in subs {
            push_sizes_row(&mut out, row);
        }
    }
    out.push_str("\n# end");
    out
}

/// Renders an agent `info` / `status` payload (`format::agent_info_payload`) as Column-0 Text.
pub fn info_text(payload: &Value) -> String {
    let obj = payload.as_object().cloned().unwrap_or_default();
    let mut out = render_header(
        &obj,
        &[
            ("root", "root"),
            ("entries", "entries"),
            ("cov", "cov"),
            ("why", "why"),
            ("be", "be"),
        ],
        &[],
    );
    out.push_str("\n# end");
    out
}

pub fn write_toon_grep(out: &mut impl Write, payload: &Value) -> io::Result<()> {
    out.write_all(grep_text(payload).as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
}

pub fn write_toon_find(out: &mut impl Write, payload: &Value) -> io::Result<()> {
    out.write_all(find_text(payload).as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
}

pub fn write_toon_recent(out: &mut impl Write, payload: &Value) -> io::Result<()> {
    out.write_all(recent_text(payload).as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
}

pub fn write_toon_sizes(out: &mut impl Write, payload: &Value) -> io::Result<()> {
    out.write_all(sizes_text(payload).as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
}

pub fn write_toon_info(out: &mut impl Write, payload: &Value) -> io::Result<()> {
    out.write_all(info_text(payload).as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
}

/// Splits space-separated header tokens while respecting JSON-quoted strings and JSON containers.
fn split_header_tokens(s: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    let mut escaped = false;
    let mut depth = 0usize;
    for ch in s.chars() {
        if in_str {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '{' | '[' => {
                depth += 1;
                cur.push(ch);
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                cur.push(ch);
            }
            c if c.is_ascii_whitespace() && depth == 0 => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if in_str || depth != 0 {
        return Err(format!("unterminated token in TOON header: {s}"));
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn parse_header_scalar(raw: &str) -> Value {
    if raw.starts_with(['"', '{', '['])
        || matches!(raw, "true" | "false" | "null")
        || raw.parse::<i64>().is_ok()
        || raw.parse::<u64>().is_ok()
    {
        serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_owned()))
    } else {
        Value::String(raw.to_owned())
    }
}

fn unescape_rel(raw: &str, prefixes: Option<&Map<String, Value>>) -> String {
    if let Some(rest) = raw.strip_prefix("./")
        && (rest.starts_with('#')
            || (rest.starts_with('@') && !is_trie_alias_path(rest, prefixes))
            || split_agent_line(rest).is_some())
    {
        return rest.to_owned();
    }
    raw.to_owned()
}

fn is_file_xray_tail(s: &str) -> bool {
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return false;
    }
    let rest = &s[digits..];
    rest == "L"
        || rest == "L, tests=none"
        || (rest.starts_with("L, tests=L")
            && !rest["L, tests=L".len()..].is_empty()
            && rest["L, tests=L".len()..]
                .bytes()
                .all(|b| b.is_ascii_digit()))
}

/// Strips a trailing TOON file-header badge (` [def]`, ` [def, 640L, tests=none]`,
/// ` [def, 1715L, tests=L1455]`, ` [640L, tests=none]`, ` [180L]`) after optional ` (N)` and `:`
/// have already been removed. Returns `(clean_rel, has_def)`.
pub(crate) fn strip_toon_file_badge(body: &str) -> (&str, bool) {
    if let Some(rel) = body.strip_suffix(" [def]") {
        return (rel, true);
    }
    if let Some(open) = body.rfind(" [")
        && let Some(inner) = body[open + 2..].strip_suffix(']')
    {
        if let Some(xr) = inner.strip_prefix("def, ")
            && is_file_xray_tail(xr)
        {
            return (&body[..open], true);
        }
        if is_file_xray_tail(inner) {
            return (&body[..open], false);
        }
    }
    (body, false)
}

fn strip_file_header(line: &str) -> Option<(&str, Option<u64>)> {
    let body = line.strip_suffix(':')?;
    let (body, count) = if let Some(open) = body.rfind(" (")
        && let Some(num_str) = body[open + 2..].strip_suffix(')')
        && let Ok(n) = num_str.parse::<u64>()
    {
        (&body[..open], Some(n))
    } else {
        (body, None)
    };
    let (rel, _) = strip_toon_file_badge(body);
    Some((rel, count))
}

fn is_inline_cert_key(k: &str) -> bool {
    matches!(
        k,
        "scanned"
            | "indexed"
            | "fullscan"
            | "hid"
            | "hidden"
            | "artifacts"
            | "caps"
            | "shown"
            | "redacted"
            | "altered"
    )
}

fn parse_xref_line(line: &str) -> Option<Value> {
    let (head, code) = line.split_once(": ")?;
    let (path, num_str) = head.rsplit_once(':')?;
    let line_num: u64 = num_str.parse().ok()?;
    Some(json!([path, line_num, code]))
}

/// Parses a Column-0 TOON grep reply back into its structured JSON representation (`b`, `m`,
/// `total_matching_files`, `f`, `p`, `hm`, `hint`, `cert`, `callees`, `refs`, etc.) to prove
/// lossless `LL(1)` framing.
pub fn parse_toon_grep(text: &str) -> Result<Value, String> {
    let mut lines = text.lines();
    let head = lines
        .next()
        .ok_or_else(|| "empty TOON grep reply".to_owned())?;
    let rest = head
        .strip_prefix('#')
        .ok_or_else(|| format!("missing '#' header: {head}"))?
        .trim();

    let mut out = Map::new();
    let mut inline_cert_tokens: Vec<String> = Vec::new();
    for tok in split_header_tokens(rest)? {
        if let Some((k, v)) = tok.split_once('=') {
            if is_inline_cert_key(k) {
                inline_cert_tokens.push(tok.clone());
                if k == "hid" {
                    out.insert("hid".into(), parse_header_scalar(v));
                } else if k == "artifacts"
                    && let Some(inner) = v.strip_prefix("out(+").and_then(|s| s.strip_suffix(')'))
                    && let Ok(n) = inner.parse::<u64>()
                {
                    out.insert("filtered_artifacts".into(), n.into());
                }
                continue;
            }
            let key = match k {
                "base" => "b",
                "files" => "total_matching_files",
                "scope" => "s",
                "defs" => "definitions",
                other => other,
            };
            out.insert(key.to_owned(), parse_header_scalar(v));
        } else {
            out.insert(tok, Value::Bool(true));
        }
    }
    if !inline_cert_tokens.is_empty() {
        out.insert("cert".into(), Value::String(inline_cert_tokens.join(" ")));
    }

    let mut prefixes: Map<String, Value> = Map::new();
    let mut files: Vec<Value> = Vec::new();
    let mut hidden_files: Vec<Value> = Vec::new();
    let mut callees: Vec<Value> = Vec::new();
    let mut refs: Vec<Value> = Vec::new();
    let mut inline_defs: Vec<Value> = Vec::new();
    let mut hm: Vec<Value> = Vec::new();
    let mut saw_end = false;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Files,
        Hidden,
        Callees,
        Refs,
        InlineDefs,
    }
    let mut section = Section::Files;

    let mut cur_file: Option<(String, Option<u64>, Vec<String>)> = None;
    let flush_cur = |cur: &mut Option<(String, Option<u64>, Vec<String>)>, dst: &mut Vec<Value>| {
        if let Some((rel, explicit_cnt, rows)) = cur.take() {
            let shown = rows
                .iter()
                .filter(|r| split_agent_line(r).is_some_and(|(_, sep, _)| sep != '-'))
                .count() as u64;
            let cnt = explicit_cnt.unwrap_or(shown);
            let vals: Vec<Value> = rows.into_iter().map(Value::String).collect();
            dst.push(json!([rel, cnt, vals]));
        }
    };

    for line in lines {
        if line == "# end" {
            let dst = if section == Section::Hidden {
                &mut hidden_files
            } else {
                &mut files
            };
            flush_cur(&mut cur_file, dst);
            saw_end = true;
            break;
        }
        if line == "# hidden:" {
            let dst = if section == Section::Hidden {
                &mut hidden_files
            } else {
                &mut files
            };
            flush_cur(&mut cur_file, dst);
            section = Section::Hidden;
            continue;
        }
        if line == "# callees:" {
            let dst = if section == Section::Hidden {
                &mut hidden_files
            } else {
                &mut files
            };
            flush_cur(&mut cur_file, dst);
            section = Section::Callees;
            continue;
        }
        if let Some(rest_refs) = line
            .strip_prefix("# refs:")
            .or_else(|| line.strip_prefix("# inline refs:"))
        {
            let dst = if section == Section::Hidden {
                &mut hidden_files
            } else {
                &mut files
            };
            flush_cur(&mut cur_file, dst);
            let trimmed = rest_refs.trim();
            if !trimmed.is_empty() {
                out.insert("refs_summary".into(), Value::String(trimmed.to_owned()));
            }
            section = Section::Refs;
            continue;
        }
        if let Some(rest_rule) = line.strip_prefix("# inline next-hop:") {
            let dst = if section == Section::Hidden {
                &mut hidden_files
            } else {
                &mut files
            };
            flush_cur(&mut cur_file, dst);
            let trimmed = rest_rule.trim();
            if !trimmed.is_empty() {
                out.insert("inline_rule".into(), Value::String(trimmed.to_owned()));
            }
            section = Section::InlineDefs;
            continue;
        }
        if let Some(p_rest) = line.strip_prefix("# p ") {
            flush_cur(&mut cur_file, &mut files);
            section = Section::Files;
            for tok in split_header_tokens(p_rest)? {
                if let Some((alias, dir)) = tok.split_once('=') {
                    prefixes.insert(alias.to_owned(), parse_header_scalar(dir));
                }
            }
            continue;
        }
        if line == "# redacted-secret" {
            if let Some((_, _, rows)) = cur_file.as_mut() {
                rows.push(REDACTED.to_owned());
            }
            continue;
        }
        if let Some(fold_rest) = line.strip_prefix("# fold ") {
            flush_cur(&mut cur_file, &mut files);
            section = Section::Files;
            let Some((meta, tpl)) = fold_rest.split_once(" tpl=") else {
                return Err(format!("malformed fold row: {line}"));
            };
            let mut hits = 0u64;
            let mut fcnt = 0u64;
            let mut samples: Vec<Value> = Vec::new();
            for tok in meta.split_whitespace() {
                if let Some(v) = tok.strip_prefix("hits=") {
                    hits = v.parse().map_err(|_| format!("bad fold hits: {v}"))?;
                } else if let Some(v) = tok.strip_prefix("files=") {
                    fcnt = v.parse().map_err(|_| format!("bad fold files: {v}"))?;
                } else if let Some(v) = tok.strip_prefix("samples=") {
                    samples = v
                        .split(',')
                        .filter(|s| !s.is_empty())
                        .map(|s| Value::String(s.to_owned()))
                        .collect();
                }
            }
            files.push(json!({
                "fold": {
                    "tpl": tpl,
                    "hits": hits,
                    "files": fcnt,
                    "sample_paths": samples,
                }
            }));
            continue;
        }
        if let Some(hm_rest) = line.strip_prefix("# hm ") {
            let dst = if section == Section::Hidden {
                &mut hidden_files
            } else {
                &mut files
            };
            flush_cur(&mut cur_file, dst);
            section = Section::Files;
            if let Some((dir, counts)) = hm_rest.rsplit_once(' ') {
                let mut row = vec![Value::String(if dir == "." {
                    String::new()
                } else {
                    dir.to_owned()
                })];
                for part in counts.split('/') {
                    row.push(parse_header_scalar(part));
                }
                hm.push(Value::Array(row));
            }
            continue;
        }
        if let Some(cert) = line.strip_prefix("# cert ") {
            flush_cur(&mut cur_file, &mut files);
            out.insert("cert".into(), Value::String(cert.to_owned()));
            continue;
        }
        if line.starts_with("# total ") {
            flush_cur(&mut cur_file, &mut files);
            continue;
        }
        if let Some(hint) = line.strip_prefix("# hint ") {
            let dst = if section == Section::Hidden {
                &mut hidden_files
            } else {
                &mut files
            };
            flush_cur(&mut cur_file, dst);
            section = Section::Files;
            out.insert("hint".into(), Value::String(hint.to_owned()));
            continue;
        }
        if let Some((key, rest)) = line
            .strip_prefix("# vis ")
            .map(|r| ("vis_files", r))
            .or_else(|| line.strip_prefix("# hid ").map(|r| ("hid_files", r)))
            .or_else(|| {
                line.strip_prefix("# redacted ")
                    .map(|r| ("redacted_files", r))
            })
        {
            flush_cur(&mut cur_file, &mut files);
            section = Section::Files;
            let vals: Vec<Value> = rest
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| Value::String(s.to_owned()))
                .collect();
            out.insert(key.to_owned(), Value::Array(vals));
            continue;
        }
        if section == Section::Callees {
            if let Some(item) = parse_xref_line(line) {
                callees.push(item);
            }
            continue;
        }
        if section == Section::Refs {
            if let Some(item) = parse_xref_line(line) {
                refs.push(item);
            }
            continue;
        }
        if section == Section::InlineDefs {
            if let Some(item) = parse_xref_line(line) {
                inline_defs.push(item);
            }
            continue;
        }
        if let Some((num, sep, rest)) = split_agent_line(line)
            && let Some((_, _, rows)) = cur_file.as_mut()
        {
            let code = rest.strip_prefix(' ').unwrap_or(rest);
            rows.push(format!("{num}{sep}{code}"));
            continue;
        }
        let dst = if section == Section::Hidden {
            &mut hidden_files
        } else {
            &mut files
        };
        flush_cur(&mut cur_file, dst);
        let pref_ref = (section == Section::Files && !prefixes.is_empty()).then_some(&prefixes);
        if let Some((rel, count)) = strip_file_header(line) {
            cur_file = Some((unescape_rel(rel, pref_ref), count, Vec::new()));
        } else if let Some(open) = line.rfind(" (")
            && let Some(num_str) = line[open + 2..].strip_suffix(')')
            && let Ok(n) = num_str.parse::<u64>()
        {
            let rel = unescape_rel(&line[..open], pref_ref);
            dst.push(json!([rel, n]));
        } else if !line.is_empty() {
            dst.push(Value::String(unescape_rel(line, pref_ref)));
        }
    }

    if !saw_end {
        return Err("missing '# end' sentinel in TOON grep reply".to_owned());
    }
    if !prefixes.is_empty() {
        out.insert("p".into(), Value::Object(prefixes));
    }
    if !hm.is_empty() {
        out.insert("hm".into(), Value::Array(hm));
    }
    if !hidden_files.is_empty() {
        out.insert("hidden_files".into(), Value::Array(hidden_files));
    }
    if !callees.is_empty() {
        out.insert("callees".into(), Value::Array(callees));
    }
    if !refs.is_empty() {
        out.insert("refs".into(), Value::Array(refs));
    }
    if !inline_defs.is_empty() {
        out.insert("inline_defs".into(), Value::Array(inline_defs));
    }
    out.insert("f".into(), Value::Array(files));
    Ok(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_env_and_flag_precedence() {
        assert_eq!(parse_env_format(None), None);
        assert_eq!(parse_env_format(Some("toon")), Some(AgentFormat::Toon));
        assert_eq!(parse_env_format(Some("JSON")), Some(AgentFormat::Json));
        // auto_agent defaults to TOON unless HYP_AGENT_FORMAT=json.
        assert!(resolve_toon(false, true, true, true, None));
        assert!(resolve_toon(
            false,
            true,
            true,
            true,
            Some(AgentFormat::Toon)
        ));
        assert!(!resolve_toon(
            false,
            true,
            true,
            true,
            Some(AgentFormat::Json)
        ));
        // Inside an agent env, explicit `-a` also promotes to TOON unless HYP_AGENT_FORMAT=json.
        assert!(resolve_toon(false, false, true, true, None));
        assert!(resolve_toon(
            false,
            false,
            true,
            true,
            Some(AgentFormat::Toon)
        ));
        assert!(!resolve_toon(
            false,
            false,
            true,
            true,
            Some(AgentFormat::Json)
        ));
        // Outside an agent env, explicit `-a` stays JSON unless HYP_AGENT_FORMAT=toon or `--toon`.
        assert!(!resolve_toon(false, false, true, false, None));
        assert!(!resolve_toon(
            false,
            false,
            true,
            false,
            Some(AgentFormat::Json)
        ));
        assert!(resolve_toon(
            false,
            false,
            true,
            false,
            Some(AgentFormat::Toon)
        ));
        assert!(resolve_toon(
            true,
            false,
            true,
            false,
            Some(AgentFormat::Json)
        ));
    }

    #[test]
    fn grep_renders_column_zero_raw_quotes_and_round_trips_losslessly() {
        let reply = json!({
            "b": "/tmp/my repo",
            "m": 3,
            "total_matching_files": 2,
            "us": 509,
            "tier0": true,
            "exact": true,
            "f": [
                [
                    "src/quote.rs",
                    2,
                    [
                        "5:pub fn check(arg: &str) -> bool {",
                        "6-let s = r#\"bad \"token\" in \\\\srv\\\\cfg\"#;",
                        "7:arg == \"ok\""
                    ]
                ],
                [
                    ".env",
                    1,
                    ["<redacted-secret-file>"]
                ]
            ]
        });
        let text = grep_text(&reply);
        assert!(
            text.starts_with("# base=\"/tmp/my repo\" m=3 files=2 exact\n"),
            "{text}"
        );
        assert!(!text.contains("us="), "us must be dropped: {text}");
        assert!(!text.contains("tier0"), "tier0 must be dropped: {text}");
        assert!(text.contains("\nsrc/quote.rs [def]:\n"), "{text}");
        assert!(
            text.contains("\n5: pub fn check(arg: &str) -> bool {\n"),
            "{text}"
        );
        assert!(
            text.contains("\n6- let s = r#\"bad \"token\" in \\\\srv\\\\cfg\"#;\n"),
            "{text}"
        );
        assert!(text.contains("\n.env (1):\n# redacted-secret\n"), "{text}");
        assert!(text.ends_with("\n# end"), "{text}");

        // Lossless round-trip restores paths, counts, raw code, and redacted sentinel.
        let parsed = parse_toon_grep(&text).unwrap();
        assert_eq!(parsed["b"], "/tmp/my repo");
        assert_eq!(parsed["m"], 3);
        assert_eq!(parsed["total_matching_files"], 2);
        assert_eq!(parsed["exact"], true);
        assert_eq!(parsed["f"], reply["f"]);
    }

    #[test]
    fn hostile_filenames_and_control_bidi_lines_stay_safely_framed() {
        let reply = json!({
            "b": "/repo",
            "m": 4,
            "total_matching_files": 4,
            "f": [
                ["#notes.md", 1, ["1:hello"]],
                ["@types/index.d.ts", 1, ["2:type X = 1;"]],
                ["12:colon.rs", 1, ["3:let a = 1;"]],
                ["evil.rs", 1, ["4:before\x1b[31m\u{202e}after"]]
            ]
        });
        let text = grep_text(&reply);
        assert!(text.contains("\n./#notes.md:\n"), "{text}");
        assert!(text.contains("\n./@types/index.d.ts [def]:\n"), "{text}");
        assert!(text.contains("\n./12:colon.rs:\n"), "{text}");
        assert!(
            text.contains("\n4~ before\\x1b[31m\\u{202e}after\n"),
            "control/bidi must use N~ sigil: {text}"
        );
        assert!(!text.contains('\x1b') && !text.contains('\u{202e}'));

        let parsed = parse_toon_grep(&text).unwrap();
        assert_eq!(parsed["f"][0][0], "#notes.md");
        assert_eq!(parsed["f"][1][0], "@types/index.d.ts");
        assert_eq!(parsed["f"][2][0], "12:colon.rs");
        assert_eq!(parsed["f"][3][2][0], "4~before\\x1b[31m\\u{202e}after");
    }

    #[test]
    fn fold_records_and_trie_prefixes_round_trip_cleanly() {
        let reply = json!({
            "b": "/repo",
            "m": 41,
            "total_matching_files": 41,
            "p": {"@0": "services/payments/v2/region_handlers"},
            "f": [
                ["@0/na_01.rs", 1, ["10:let _s = TelemetrySpan::enter(\"a\");"]],
                {
                    "fold": {
                        "tpl": "let _s = TelemetrySpan::enter(\"*\");",
                        "hits": 38,
                        "files": 38,
                        "sample_paths": ["services/s3.rs", "services/s40.rs"]
                    }
                }
            ],
            "hm": [["services", 40, 40]],
            "hint": "add -. for dotfiles"
        });
        let text = grep_text(&reply);
        assert!(
            text.contains("\n# p @0=services/payments/v2/region_handlers\n"),
            "{text}"
        );
        assert!(
            text.contains("\n@0/na_01.rs:\n"),
            "trie alias must not be ./-prefixed: {text}"
        );
        assert!(
            text.contains(
                "\n# fold hits=38 files=38 samples=services/s3.rs,services/s40.rs tpl=let _s = TelemetrySpan::enter(\"*\");\n"
            ),
            "{text}"
        );
        let parsed = parse_toon_grep(&text).unwrap();
        assert_eq!(parsed["p"], reply["p"]);
        assert_eq!(parsed["f"], reply["f"]);
        assert_eq!(parsed["hm"], reply["hm"]);
        assert_eq!(parsed["hint"], "add -. for dotfiles");
    }

    #[test]
    fn renders_sizes_find_recent_and_info() {
        let sizes = json!({
            "b": "/repo/services",
            "f": [["ledger", 27322866, 4994, 50], ["gateway", "err", "denied"]],
            "us": 12
        });
        assert_eq!(
            sizes_text(&sizes),
            "# base=/repo/services\n# path\tbytes\tfiles\tdirs\nledger\t27322866\t4994\t50\ngateway\terr\tdenied\n# end"
        );
        let find = json!({
            "b": "/repo",
            "h": ["src/a.rs\t4K\t1m", "#bad.md\t10\t2s"],
            "trunc": true,
            "hm": [["src", 9]],
            "us": 5
        });
        assert_eq!(
            find_text(&find),
            "# base=/repo trunc\nsrc/a.rs\t4K\t1m\n./#bad.md\t10\t2s\n# hm src 9\n# end"
        );
        let recent = json!({
            "b": "/repo",
            "m": ["a.rs\t4K\t1m"],
            "d": ["old.rs\t2m"],
            "us": 9
        });
        assert_eq!(
            recent_text(&recent),
            "# base=/repo\na.rs\t4K\t1m\n# deleted:\nold.rs\t2m\n# end"
        );
        let info = json!({"root": "/repo", "entries": 50000, "be": "fsevents"});
        assert_eq!(
            info_text(&info),
            "# root=/repo entries=50000 be=fsevents\n# end"
        );
    }

    #[test]
    fn count_collapse_exts_renders_unquoted_and_round_trips() {
        let reply = json!({
            "b": "/repo/crates/storage",
            "m": 17,
            "total_matching_files": 17,
            "exact": true,
            "f_omitted": true,
            "exts": "rs:17"
        });
        let text = grep_text(&reply);
        assert_eq!(
            text,
            "# base=/repo/crates/storage m=17 files=17 exact exts=rs:17\n# end"
        );
        assert!(!text.contains("f_omitted"));
        let parsed = parse_toon_grep(&text).unwrap();
        assert_eq!(parsed["m"], 17);
        assert_eq!(parsed["total_matching_files"], 17);
        assert_eq!(parsed["exts"], "rs:17");
    }

    #[test]
    fn defs_and_comments_omitted_render_and_round_trip_losslessly() {
        let reply = json!({
            "b": "/repo",
            "m": 397,
            "total_matching_files": 221,
            "exact": true,
            "definitions": 1,
            "imports_omitted": 156,
            "comments_omitted": 62,
            "f": [["crates/storage/src/lease_coordinator.rs", 1, ["6:pub struct ShardLeaseCoordinator {"]]]
        });
        let text = grep_text(&reply);
        assert!(
            text.starts_with(
                "# base=/repo m=397 files=221 exact defs=1 imports_omitted=156 comments_omitted=62\n"
            ),
            "{text}"
        );
        let parsed = parse_toon_grep(&text).unwrap();
        assert_eq!(parsed["definitions"], 1);
        assert_eq!(parsed["imports_omitted"], 156);
        assert_eq!(parsed["comments_omitted"], 62);
        assert_eq!(parsed["exact"], true);
    }
}
