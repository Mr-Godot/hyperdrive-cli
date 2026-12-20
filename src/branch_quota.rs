//! Fair per-branch quota and zero-hit branch diagnostics for agent `hyp g` alternations.
//!
//! When an agent searches multiple branches (`A|B|C` or `-e A -e B`), a noisy branch can fill
//! `max_files` / `token_budget` and starve other branches, or one visible match can mask that
//! another branch only exists in skipped hidden dotfiles (`0` visible hits). This module parses
//! simple alternation branches, probes missing or under-represented branches in the same CLI
//! invocation, schedules fair per-branch slots before remaining noisy hits, and emits
//! `unmatched_branches`, `hidden_branch_hits` (count only, never secret contents), and a
//! targeted `hint`.

use crate::client;
use crate::grep::{GrepOpts, Output, reply_has_matches};
use crate::tier0::{self, has_uppercase};
use crate::xray_context::{Lang, expand_declaration};
use serde_json::{Map, Value, json};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

const MIN_BRANCHES: usize = 2;
const MAX_BRANCHES: usize = 25;
const MAX_PROBE_BRANCHES: usize = 25;
const AGENT_MAX_FILES: usize = 25;
const AGENT_PER_FILE: usize = 3;
const AGENT_SINGLE_FILE_PER_FILE: usize = 25;
const AGENT_LINE_CHARS: u64 = 160;
const AGENT_TOKEN_BUDGET: u64 = 1_500;
const SUBQUERY_MAX_TOKEN_BUDGET: u64 = 8_000;
const HIDDEN_PROBE_MAX_FILES: u64 = 25;
const HUB_MAX_FILES: usize = 14;
const SMALL_SET_MAX_FILES: usize = 6;
const HUB_BRANCH_CAP_MAX: usize = 12;
const SMALL_SET_MAX_MATCHES: u64 = 24;
const SMALL_SET_PER_FILE_CAP: usize = 8;
const SMALL_SET_MAX_ADDED_BYTES: usize = 1_200;
const SINGLE_FILE_MAX_ADDED_BYTES: usize = 2_400;
const DENSE_HUB_MAX_QUERY_FILES: usize = 5;
const DENSE_HUB_MAX_TOP_FILES: usize = 2;
const DENSE_HUB_FIRST_WINDOW: usize = 10;
const DENSE_HUB_CLUSTER_MIN_HITS: usize = 6;
const DENSE_HUB_CLUSTER_SPAN_LINES: u64 = 30;
const DENSE_HUB_PER_FILE_CAP: usize = 18;
const DENSE_HUB_MAX_ADDED_BYTES: usize = 1_800;
const HUB_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const HUB_BINARY_PROBE_BYTES: usize = 8_192;
const HINT_HIDDEN: &str = "unmatched branch(es) skipped hidden dotfiles; re-run with -.";
const HINT_NONE_HIDDEN: &str = "unmatched branch(es) matched 0 files (visible or hidden dotfiles)";

#[derive(Debug, Clone)]
enum BranchMatcher {
    Literal {
        needle: String,
        insensitive: bool,
        line_regexp: bool,
        has_control: bool,
    },
    Regex {
        re: regex_lite::Regex,
        has_word_boundary: bool,
        line_regexp: bool,
    },
}

impl BranchMatcher {
    fn new(pattern: &str, mode: &str, insensitive: bool, line_regexp: bool) -> Option<Self> {
        if mode == "literal" {
            let has_control = pattern.bytes().any(|b| b < 0x20);
            if insensitive && !pattern.is_ascii() {
                let anchored = if line_regexp {
                    format!("^(?:{})$", regex_lite::escape(pattern))
                } else {
                    regex_lite::escape(pattern)
                };
                let re = regex_lite::RegexBuilder::new(&anchored)
                    .case_insensitive(true)
                    .size_limit(1 << 20)
                    .build()
                    .ok()?;
                return Some(Self::Regex {
                    re,
                    has_word_boundary: false,
                    line_regexp,
                });
            }
            return Some(Self::Literal {
                needle: if insensitive {
                    pattern.to_ascii_lowercase()
                } else {
                    pattern.to_owned()
                },
                insensitive,
                line_regexp,
                has_control,
            });
        }

        let anchored = if line_regexp {
            format!("^(?:{pattern})$")
        } else {
            pattern.to_owned()
        };
        let re = regex_lite::RegexBuilder::new(&anchored)
            .case_insensitive(insensitive)
            .size_limit(1 << 20)
            .build()
            .ok()?;
        if re.is_match("") {
            return None;
        }
        Some(Self::Regex {
            re,
            has_word_boundary: pattern.contains(r"\b") || pattern.contains(r"\B"),
            line_regexp,
        })
    }

    fn matches_line(&self, text: &str) -> bool {
        let clipped = text.starts_with("...") || text.ends_with("...");
        match self {
            Self::Literal {
                needle,
                insensitive,
                line_regexp,
                has_control,
            } => {
                if *has_control || (*line_regexp && clipped) {
                    return false;
                }
                if *line_regexp {
                    if *insensitive {
                        text.eq_ignore_ascii_case(needle)
                    } else {
                        text == needle
                    }
                } else if *insensitive {
                    find_ascii_ci(text.as_bytes(), needle.as_bytes()).is_some()
                } else {
                    text.contains(needle.as_str())
                }
            }
            Self::Regex {
                re,
                has_word_boundary,
                line_regexp,
            } => {
                if (*has_word_boundary || *line_regexp) && clipped {
                    return false;
                }
                re.is_match(text)
            }
        }
    }

    fn matches_raw_line(&self, raw: &str) -> Option<usize> {
        match self {
            Self::Literal {
                needle,
                insensitive,
                line_regexp,
                has_control,
            } => {
                if *has_control {
                    return None;
                }
                if *line_regexp {
                    let ok = if *insensitive {
                        raw.eq_ignore_ascii_case(needle)
                    } else {
                        raw == needle
                    };
                    ok.then_some(0)
                } else if *insensitive {
                    find_ascii_ci(raw.as_bytes(), needle.as_bytes())
                } else {
                    raw.find(needle.as_str())
                }
            }
            Self::Regex { re, .. } => re.find(raw).map(|m| m.start()),
        }
    }
}

fn find_ascii_ci(hay: &[u8], lower_needle: &[u8]) -> Option<usize> {
    let n = lower_needle.len();
    if n == 0 || hay.len() < n {
        return None;
    }
    let first = lower_needle[0];
    let alt = first.to_ascii_uppercase();
    let last = hay.len() - n;
    for i in 0..=last {
        let b = hay[i];
        if (b == first || b == alt) && hay[i..i + n].eq_ignore_ascii_case(lower_needle) {
            return Some(i);
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct Branch {
    pub label: String,
    pub pattern: String,
    pub mode: &'static str,
    matcher: BranchMatcher,
}

impl Branch {
    pub fn matches_line(&self, text: &str) -> bool {
        self.matcher.matches_line(text)
    }

    pub(crate) fn matches_raw_line(&self, raw: &str) -> Option<usize> {
        self.matcher.matches_raw_line(raw)
    }
}

#[derive(Debug, Clone)]
pub struct BranchPlan {
    pub branches: Vec<Branch>,
    pub effective_case: &'static str,
}

#[derive(Debug, Clone)]
struct BranchSpec {
    pattern: String,
    mode: &'static str,
}

impl BranchPlan {
    /// Extracts simple top-level alternation branches (`2..=16`) from `opts` in eligible agent
    /// searches (`!count`, `!invert`, `!files_without_match`, `!quiet`, `offset == 0`).
    pub fn from_opts(opts: &GrepOpts) -> Option<Self> {
        if !opts.agent
            || opts.quiet
            || opts.invert
            || opts.files_without_match
            || opts.output == Output::Count
            || opts.offset.unwrap_or(0) > 0
        {
            return None;
        }
        let insensitive = is_effective_insensitive(opts);
        let effective_case = if insensitive {
            "insensitive"
        } else {
            "sensitive"
        };

        let specs = extract_specs(opts)?;
        let mut seen = HashSet::with_capacity(specs.len());
        let mut branches = Vec::with_capacity(specs.len());
        for spec in specs {
            if spec.pattern.is_empty() {
                return None;
            }
            let dedup_key = if insensitive && spec.mode == "literal" && spec.pattern.is_ascii() {
                format!("L:{}", spec.pattern.to_ascii_lowercase())
            } else {
                format!("{}:{}", spec.mode, spec.pattern)
            };
            if !seen.insert(dedup_key) {
                continue;
            }
            let matcher =
                BranchMatcher::new(&spec.pattern, spec.mode, insensitive, opts.line_regexp)?;
            branches.push(Branch {
                label: spec.pattern.clone(),
                pattern: spec.pattern,
                mode: spec.mode,
                matcher,
            });
        }
        if !(MIN_BRANCHES..=MAX_BRANCHES).contains(&branches.len()) {
            return None;
        }
        Some(Self {
            branches,
            effective_case,
        })
    }
}

fn is_effective_insensitive(opts: &GrepOpts) -> bool {
    match opts.case {
        "sensitive" => false,
        "insensitive" => true,
        _ => {
            let regex = opts.mode == "regex";
            if let Some(p) = &opts.pattern {
                !has_uppercase(p, regex)
            } else {
                !opts.patterns.iter().any(|p| has_uppercase(p, regex))
            }
        }
    }
}

fn extract_specs(opts: &GrepOpts) -> Option<Vec<BranchSpec>> {
    if !opts.patterns.is_empty() {
        if opts.mode != "literal" || !(MIN_BRANCHES..=MAX_BRANCHES).contains(&opts.patterns.len()) {
            return None;
        }
        return Some(
            opts.patterns
                .iter()
                .map(|p| BranchSpec {
                    pattern: p.clone(),
                    mode: "literal",
                })
                .collect(),
        );
    }
    if opts.mode != "regex" {
        return None;
    }
    if !opts.branch_sources.is_empty() {
        let mut out = Vec::new();
        for src in &opts.branch_sources {
            if !opts.explicit_mode && !crate::grep::looks_like_regex(src) {
                out.push(BranchSpec {
                    pattern: src.clone(),
                    mode: "literal",
                });
            } else {
                out.extend(split_simple_regex_branches(src)?);
            }
        }
        return (MIN_BRANCHES..=MAX_BRANCHES)
            .contains(&out.len())
            .then_some(out);
    }
    let pat = opts.pattern.as_deref()?;
    let parts = split_simple_regex_branches(pat)?;
    (MIN_BRANCHES..=MAX_BRANCHES)
        .contains(&parts.len())
        .then_some(parts)
}

/// Splits a top-level regex alternation on unescaped `|` outside `[...]` character classes
/// (`#179`), supporting character classes (`[0-9A-Z]`), repetition braces (`{16}`, `{10,}`),
/// quantifiers (`*`, `+`, `?`), and line anchors (`^`, `$`), while rejecting parentheses
/// (nested groups / inline flags) and exotic backreferences.
fn split_simple_regex_branches(pat: &str) -> Option<Vec<BranchSpec>> {
    let mut specs = Vec::new();
    let mut start = 0usize;
    let mut has_regex_syntax = false;
    let mut in_class = false;
    let mut class_just_opened = false;
    let mut in_brace = false;
    let mut chars = pat.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            let (_, esc) = chars.next()?;
            if !is_allowed_escape(esc) {
                return None;
            }
            has_regex_syntax = true;
            class_just_opened = false;
            continue;
        }
        if in_class {
            if ch == '^' && class_just_opened {
                continue;
            }
            if ch == ']' && !class_just_opened {
                in_class = false;
            } else {
                class_just_opened = false;
            }
            continue;
        }
        if in_brace {
            match ch {
                '0'..='9' | ',' => continue,
                '}' => {
                    in_brace = false;
                    continue;
                }
                _ => return None,
            }
        }
        match ch {
            '|' => {
                let piece = &pat[start..idx];
                if piece.is_empty() {
                    return None;
                }
                specs.push(BranchSpec {
                    pattern: piece.to_owned(),
                    mode: if has_regex_syntax { "regex" } else { "literal" },
                });
                start = idx + 1;
                has_regex_syntax = false;
            }
            '[' => {
                in_class = true;
                class_just_opened = true;
                has_regex_syntax = true;
            }
            '{' => {
                in_brace = true;
                has_regex_syntax = true;
            }
            '.' | '*' | '+' | '?' | '^' | '$' => {
                has_regex_syntax = true;
            }
            '(' | ')' | ']' | '}' => return None,
            _ => {}
        }
    }
    if in_class || in_brace {
        return None;
    }
    let tail = &pat[start..];
    if tail.is_empty() {
        return None;
    }
    specs.push(BranchSpec {
        pattern: tail.to_owned(),
        mode: if has_regex_syntax { "regex" } else { "literal" },
    });
    Some(specs)
}

fn is_allowed_escape(c: char) -> bool {
    matches!(
        c,
        'b' | 'B'
            | 'd'
            | 'D'
            | 's'
            | 'S'
            | 'w'
            | 'W'
            | 'n'
            | 'r'
            | 't'
            | '\\'
            | '.'
            | '|'
            | '('
            | ')'
            | '['
            | ']'
            | '{'
            | '}'
            | '*'
            | '+'
            | '?'
            | '^'
            | '$'
            | '-'
            | '/'
            | '&'
            | '~'
            | '#'
    )
}

#[derive(Debug, Clone)]
struct MergedFile {
    abs_path: PathBuf,
    match_count: u64,
    redacted: bool,
    lines: Vec<String>,
    branches: Vec<usize>,
    is_files_output: bool,
    hub_scanned: bool,
}

impl MergedFile {
    fn add_branch(&mut self, bi: usize) {
        if !self.branches.contains(&bi) {
            self.branches.push(bi);
        }
    }
}

#[derive(Debug, Clone)]
struct HubCandidate {
    line_no: u64,
    first_match_byte: usize,
    branches: Vec<usize>,
    score: u8,
}

fn wants_hub_promotion(opts: &GrepOpts) -> bool {
    opts.agent
        && opts.per_file.is_none()
        && opts.output == Output::Matches
        && !opts.json
        && !opts.only_matching
        && !opts.invert
        && opts.context.is_none()
        && opts.before_context.is_none()
        && opts.after_context.is_none()
}

fn is_hub_import_line(t: &str) -> bool {
    t.starts_with("use ")
        || t.starts_with("pub use ")
        || (t.starts_with("pub(") && t.contains(") use "))
        || t.starts_with("import ")
        || t.starts_with("from ")
}

fn is_hub_decl_line(mut s: &str) -> bool {
    if s.starts_with("#define ") {
        return true;
    }
    loop {
        if let Some(after_pub) = s.strip_prefix("pub(") {
            let Some(close) = after_pub.find(')') else {
                return false;
            };
            s = after_pub[close + 1..].trim_start();
            continue;
        }
        if let Some(after_ext) = s.strip_prefix("extern \"") {
            let Some(close) = after_ext.find('"') else {
                return false;
            };
            s = after_ext[close + 1..].trim_start();
            continue;
        }
        let Some((kw, rest)) = s.split_once(char::is_whitespace) else {
            return s.starts_with("impl<");
        };
        if matches!(
            kw,
            "pub"
                | "export"
                | "default"
                | "async"
                | "unsafe"
                | "extern"
                | "abstract"
                | "final"
                | "override"
                | "virtual"
                | "inline"
                | "constexpr"
        ) {
            s = rest.trim_start();
            continue;
        }
        if matches!(kw, "const" | "static") {
            let next = rest.trim_start();
            if next.starts_with("fn ") || next.starts_with("unsafe ") {
                s = next;
                continue;
            }
            return true;
        }
        return matches!(
            kw,
            "fn" | "struct"
                | "enum"
                | "trait"
                | "type"
                | "impl"
                | "mod"
                | "def"
                | "class"
                | "func"
                | "function"
                | "interface"
        ) || kw.starts_with("impl<");
    }
}

fn decl_header_end_byte(raw: &str) -> usize {
    let mut in_str = false;
    let mut esc = false;
    for (idx, b) in raw.bytes().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'=' => return idx,
            _ => {}
        }
    }
    raw.len()
}

fn score_hub_line(raw: &str, first_match_byte: usize) -> u8 {
    let t = raw.trim();
    if t.starts_with("//")
        || t.starts_with("/*")
        || t == "*"
        || t.starts_with("* ")
        || t.starts_with("*\t")
        || (t.starts_with('#')
            && !t.starts_with("#[")
            && !t.starts_with("#![")
            && !t.starts_with("#define "))
    {
        return 1;
    }
    if is_hub_import_line(t) {
        return 0;
    }
    if is_hub_decl_line(t) {
        if first_match_byte < decl_header_end_byte(raw) {
            return 4;
        }
        return 2;
    }
    2
}

fn read_verified_hub_lines(path: &Path, shown_lines: &[String]) -> Option<Vec<String>> {
    let name = path.file_name()?.to_string_lossy().into_owned();
    if tier0::is_secret_file(&name) || crate::slice::classify_sensitive_file(path) {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() == 0
        || meta.len() > HUB_MAX_FILE_BYTES
    {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    if bytes[..bytes.len().min(HUB_BINARY_PROBE_BYTES)].contains(&0) {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes);
    let body = text.strip_suffix('\n').unwrap_or(&text);
    let raw_lines: Vec<String> = body
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l).to_owned())
        .collect();
    let mut verified_any = false;
    for entry in shown_lines {
        let Some((n, is_match, reported)) = parse_agent_line(entry) else {
            continue;
        };
        if !is_match {
            continue;
        }
        let actual = raw_lines.get((n as usize).checked_sub(1)?)?;
        let actual_alnum = crate::grep::letters_and_digits(actual);
        let mut cursor = 0usize;
        for part in reported.split("...") {
            let needle = crate::grep::letters_and_digits(part);
            let found = actual_alnum[cursor..].find(&needle)?;
            cursor += found + needle.len();
        }
        verified_any = true;
    }
    if !verified_any {
        return None;
    }
    Some(raw_lines)
}

fn format_hub_agent_line(line_no: u64, raw: &str, match_byte: usize, line_cap: usize) -> String {
    let trimmed_start = raw.trim_start();
    let lead_bytes = raw.len().saturating_sub(trimmed_start.len());
    let trimmed = trimmed_start.trim_end();
    let focus = match_byte.saturating_sub(lead_bytes).min(trimmed.len());
    let body = if !crate::skeleton_map::windowing_disabled() {
        crate::format::agent_clean(&crate::skeleton_map::window_around_match_byte(
            trimmed, focus, line_cap,
        ))
    } else {
        crate::grep::micro_line(trimmed, line_cap)
    };
    format!("{line_no}:{}", body.trim())
}

fn is_test_hub_path(path: &Path) -> bool {
    let s = path.to_string_lossy().replace('\\', "/");
    s.contains("/tests/")
        || s.contains("/test/")
        || s.contains("/__tests__/")
        || s.ends_with("_test.rs")
        || s.ends_with("_tests.rs")
}

fn dense_cluster_end_line(candidates: &[HubCandidate]) -> Option<u64> {
    let first = &candidates[..candidates.len().min(DENSE_HUB_FIRST_WINDOW)];
    if first.len() < DENSE_HUB_CLUSTER_MIN_HITS {
        return None;
    }
    let mut cluster_end: Option<u64> = None;
    for start in 0..=(first.len() - DENSE_HUB_CLUSTER_MIN_HITS) {
        let end = start + DENSE_HUB_CLUSTER_MIN_HITS - 1;
        if first[end].line_no.saturating_sub(first[start].line_no) <= DENSE_HUB_CLUSTER_SPAN_LINES {
            let base_line = first[start].line_no;
            let last = candidates
                .iter()
                .filter(|c| c.line_no >= base_line)
                .take_while(|c| c.line_no.saturating_sub(base_line) <= DENSE_HUB_CLUSTER_SPAN_LINES)
                .last()
                .map_or(first[end].line_no, |c| c.line_no);
            cluster_end = Some(cluster_end.map_or(last, |cur| cur.max(last)));
        }
    }
    cluster_end
}

#[allow(clippy::too_many_arguments)]
fn promote_and_unclip_hub_files(
    opts: &GrepOpts,
    plan: &BranchPlan,
    base: &Path,
    files: &mut [MergedFile],
    target_indices: &[usize],
    observed_counts: &mut [usize],
    primary_truncated: bool,
    total_matches: u64,
) -> bool {
    if !wants_hub_promotion(opts)
        || target_indices.is_empty()
        || target_indices.len() > HUB_MAX_FILES
    {
        return false;
    }
    let num_branches = plan.branches.len();
    let line_cap = opts.max_columns.unwrap_or(AGENT_LINE_CHARS) as usize;
    let budget_bytes = (opts.token_budget.unwrap_or(AGENT_TOKEN_BUDGET) * 4) as usize;
    let branch_file_cap = (AGENT_PER_FILE + num_branches).min(HUB_BRANCH_CAP_MAX);
    let single_file_unclip = !primary_truncated && files.len() == 1 && target_indices.len() == 1;
    let allow_small_unclip = !primary_truncated
        && target_indices.len() <= SMALL_SET_MAX_FILES
        && total_matches <= SMALL_SET_MAX_MATCHES;
    let allow_dense_hub_unclip = !primary_truncated
        && opts.per_file.is_none()
        && files.len() <= DENSE_HUB_MAX_QUERY_FILES
        && target_indices.len() <= DENSE_HUB_MAX_QUERY_FILES;

    let mut est_bytes = base.to_string_lossy().len() + 128;
    for &fi in target_indices {
        let rel_len = rel_to_base(&files[fi].abs_path, base, false).len();
        let lines_len: usize = files[fi].lines.iter().map(|l| l.len() + 3).sum();
        est_bytes = est_bytes.saturating_add(rel_len + 16 + lines_len);
    }

    let mut ordered_targets: Vec<usize> = target_indices.to_vec();
    if allow_dense_hub_unclip && ordered_targets.len() > 1 {
        ordered_targets.sort_by_key(|&fi| {
            (
                is_test_hub_path(&files[fi].abs_path),
                Reverse(files[fi].match_count),
                Reverse(files[fi].branches.len()),
                fi,
            )
        });
    }

    let mut small_unclip_added = 0usize;
    let mut dense_unclip_added = 0usize;
    let mut dense_hubs_unclipped = 0usize;
    let mut any_modified = false;

    for fi in ordered_targets {
        if files[fi].redacted
            || files[fi].is_files_output
            || files[fi].hub_scanned
            || files[fi].match_count <= files[fi].lines.len() as u64
        {
            continue;
        }
        files[fi].hub_scanned = true;
        let Some(raw_lines) = read_verified_hub_lines(&files[fi].abs_path, &files[fi].lines) else {
            continue;
        };

        let mut candidates: Vec<HubCandidate> = Vec::new();
        let mut by_line_branches: HashMap<u64, (Vec<usize>, u8)> = HashMap::new();
        for (idx, raw) in raw_lines.iter().enumerate() {
            let mut matched_branches = Vec::new();
            let mut first_byte = None;
            for (bi, br) in plan.branches.iter().enumerate() {
                if let Some(pos) = br.matches_raw_line(raw) {
                    if first_byte.is_none_or(|cur| pos < cur) {
                        first_byte = Some(pos);
                    }
                    matched_branches.push(bi);
                }
            }
            if let Some(pos) = first_byte {
                let line_no = idx as u64 + 1;
                let score = score_hub_line(raw, pos);
                by_line_branches.insert(line_no, (matched_branches.clone(), score));
                candidates.push(HubCandidate {
                    line_no,
                    first_match_byte: pos,
                    branches: matched_branches,
                    score,
                });
            }
        }
        if candidates.is_empty() {
            continue;
        }

        let mut kept: BTreeMap<u64, String> = BTreeMap::new();
        let mut branch_refcounts = vec![0usize; num_branches];
        for entry in &files[fi].lines {
            if let Some((n, is_match, text)) = parse_agent_line(entry) {
                if is_match {
                    if let Some((brs, _)) = by_line_branches.get(&n) {
                        for &b in brs {
                            branch_refcounts[b] += 1;
                        }
                    } else {
                        for (bi, br) in plan.branches.iter().enumerate() {
                            if br.matches_line(text) {
                                branch_refcounts[bi] += 1;
                            }
                        }
                    }
                }
                kept.insert(n, entry.clone());
            }
        }

        let mut file_modified = false;

        // Pass 1: Same-file missing-branch guarantee up to `(3 + num_branches).min(12)`.
        for bi in 0..num_branches {
            if branch_refcounts[bi] > 0 {
                continue;
            }
            let best = candidates
                .iter()
                .filter(|c| !kept.contains_key(&c.line_no) && c.branches.contains(&bi))
                .max_by_key(|c| {
                    let newly_covered = c
                        .branches
                        .iter()
                        .filter(|&&b| branch_refcounts[b] == 0)
                        .count();
                    (c.score, newly_covered, Reverse(c.line_no))
                });
            let Some(cand) = best else {
                continue;
            };
            let entry = format_hub_agent_line(
                cand.line_no,
                &raw_lines[cand.line_no as usize - 1],
                cand.first_match_byte,
                line_cap,
            );
            let cost = entry.len() + 3;

            if kept.len() >= branch_file_cap {
                let victim = kept
                    .keys()
                    .copied()
                    .filter(|&ln| {
                        by_line_branches.get(&ln).is_some_and(|(brs, _)| {
                            !brs.is_empty() && brs.iter().all(|&b| branch_refcounts[b] >= 2)
                        })
                    })
                    .min_by_key(|&ln| {
                        let sc = by_line_branches.get(&ln).map_or(2, |(_, s)| *s);
                        (sc, Reverse(ln))
                    });
                let Some(v_ln) = victim else {
                    continue;
                };
                let v_cost = kept.get(&v_ln).map_or(0, |s| s.len() + 3);
                if est_bytes.saturating_add(cost).saturating_sub(v_cost) > budget_bytes {
                    continue;
                }
                kept.remove(&v_ln);
                est_bytes = est_bytes.saturating_sub(v_cost);
                if let Some((brs, _)) = by_line_branches.get(&v_ln) {
                    for &b in brs {
                        branch_refcounts[b] = branch_refcounts[b].saturating_sub(1);
                    }
                }
            } else if est_bytes + cost > budget_bytes {
                break;
            }

            kept.insert(cand.line_no, entry);
            est_bytes += cost;
            for &b in &cand.branches {
                branch_refcounts[b] += 1;
            }
            file_modified = true;
        }

        // Pass 2: Single-file (`files == 1`, `<= 25` matches, `<= +2,400 B`), small-set
        // (`<= 6` files, `m <= 24`, file `<= 8` matches, `<= +1,200 B`), or top-2 `[def]` hub
        // dense-cluster unclip (`<= 5` files, `>= 6` of first `10` hits in `<= 30` lines ->
        // up to `18` matches inside `<= +1,800 B` total, preserving downstream call sites).
        let has_def_candidate = candidates.iter().any(|c| {
            c.score >= 4
                || raw_lines
                    .get(c.line_no as usize - 1)
                    .is_some_and(|r| crate::template_fold::is_definition_line(r.trim()))
        });
        let pass2_params: Option<(usize, usize, Option<u64>, bool)> =
            if single_file_unclip && files[fi].match_count <= AGENT_SINGLE_FILE_PER_FILE as u64 {
                Some((
                    AGENT_SINGLE_FILE_PER_FILE,
                    SINGLE_FILE_MAX_ADDED_BYTES,
                    None,
                    false,
                ))
            } else if allow_small_unclip && files[fi].match_count <= SMALL_SET_PER_FILE_CAP as u64 {
                Some((
                    SMALL_SET_PER_FILE_CAP,
                    SMALL_SET_MAX_ADDED_BYTES,
                    None,
                    false,
                ))
            } else if allow_dense_hub_unclip
                && dense_hubs_unclipped < DENSE_HUB_MAX_TOP_FILES
                && has_def_candidate
                && let Some(cluster_end) = dense_cluster_end_line(&candidates)
            {
                dense_hubs_unclipped += 1;
                Some((
                    DENSE_HUB_PER_FILE_CAP,
                    DENSE_HUB_MAX_ADDED_BYTES,
                    Some(cluster_end),
                    true,
                ))
            } else {
                None
            };
        if let Some((cap_target, max_added_bytes, dense_cluster_end, is_dense_mode)) = pass2_params
        {
            let unclip_cap = cap_target.max(kept.len());
            let lang = Lang::from_rel_path(&files[fi].abs_path.to_string_lossy());
            let mut pinpoint_covered_spans: Vec<(u64, u64)> = Vec::new();
            if single_file_unclip
                && files[fi].match_count > SMALL_SET_PER_FILE_CAP as u64
                && opts.toon
                && !opts.json
                && lang.is_code()
            {
                for &ln in kept.keys() {
                    if by_line_branches.get(&ln).is_some_and(|(_, sc)| *sc >= 4)
                        && let Some(idx) = (ln as usize).checked_sub(1)
                        && idx < raw_lines.len()
                    {
                        let end_idx = expand_declaration(&raw_lines, idx, lang, 46);
                        if end_idx > idx && (end_idx - idx + 1) <= 45 {
                            pinpoint_covered_spans.push((ln, end_idx as u64 + 1));
                        }
                    }
                }
            }
            let mut decl_lines_kept = kept
                .keys()
                .filter(|&&ln| {
                    raw_lines
                        .get(ln as usize - 1)
                        .is_some_and(|r| is_hub_decl_line(r.trim()))
                })
                .count();
            let mut remaining: Vec<&HubCandidate> = candidates
                .iter()
                .filter(|c| {
                    !kept.contains_key(&c.line_no)
                        && !pinpoint_covered_spans
                            .iter()
                            .any(|&(s, e)| c.line_no > s && c.line_no <= e)
                })
                .collect();
            if let Some(cluster_end) = dense_cluster_end {
                remaining.sort_by_key(|c| {
                    let downstream_code = u8::from(c.score >= 2 && c.line_no > cluster_end);
                    (Reverse(downstream_code), Reverse(c.score), c.line_no)
                });
            } else {
                remaining.sort_by_key(|c| (Reverse(c.score), c.line_no));
            }
            for cand in remaining {
                if kept.len() >= unclip_cap {
                    break;
                }
                let raw = &raw_lines[cand.line_no as usize - 1];
                let is_decl = is_hub_decl_line(raw.trim());
                if is_decl && cand.score < 4 && decl_lines_kept >= 4 {
                    continue;
                }
                let entry =
                    format_hub_agent_line(cand.line_no, raw, cand.first_match_byte, line_cap);
                let cost = entry.len() + 3;
                let used_added = if is_dense_mode {
                    dense_unclip_added
                } else {
                    small_unclip_added
                };
                if used_added + cost > max_added_bytes || est_bytes + cost > budget_bytes {
                    break;
                }
                kept.insert(cand.line_no, entry);
                if is_decl {
                    decl_lines_kept += 1;
                }
                if is_dense_mode {
                    dense_unclip_added += cost;
                } else {
                    small_unclip_added += cost;
                }
                est_bytes += cost;
                for &b in &cand.branches {
                    branch_refcounts[b] += 1;
                }
                file_modified = true;
            }
        }

        if file_modified {
            files[fi].lines = kept.into_values().collect();
            files[fi].match_count = files[fi].match_count.max(files[fi].lines.len() as u64);
            for (bi, &cnt) in branch_refcounts.iter().enumerate() {
                if cnt > 0 && !files[fi].branches.contains(&bi) {
                    files[fi].add_branch(bi);
                    observed_counts[bi] += 1;
                }
            }
            any_modified = true;
        }
    }

    any_modified
}

/// Applies Fair Per-Branch Quota and per-branch zero-hit diagnostics to `reply` when `opts`
/// is an eligible multi-branch agent search and `reply` has at least one visible match.
pub fn apply<F>(
    opts: &GrepOpts,
    scope: &Path,
    reply: &mut Value,
    mut query_fn: F,
) -> Result<(), String>
where
    F: FnMut(&GrepOpts) -> Result<Value, String>,
{
    let Some(plan) = BranchPlan::from_opts(opts) else {
        return Ok(());
    };
    if !reply_has_matches(reply, true) {
        return Ok(());
    }

    let started = Instant::now();
    let slots = opts.limit.unwrap_or(AGENT_MAX_FILES as u64) as usize;
    let per_file = opts.per_file.unwrap_or(if scope.is_file() {
        AGENT_SINGLE_FILE_PER_FILE as u64
    } else {
        AGENT_PER_FILE as u64
    }) as usize;
    let num_branches = plan.branches.len();
    let quota = 2usize.max(slots / num_branches);
    let is_files_output = opts.output == Output::Files;

    let primary_base = reply_base(reply, scope);
    let primary_tuples = reply["f"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let primary_files_len = primary_tuples.len();
    let primary_total_files = reply["total_matching_files"]
        .as_u64()
        .unwrap_or(primary_files_len as u64);
    let primary_m = reply["m"].as_u64().unwrap_or(0);
    let primary_truncated =
        reply["trunc"].as_bool().unwrap_or(false) || primary_total_files > primary_files_len as u64;

    let mut files: Vec<MergedFile> = Vec::with_capacity(primary_files_len);
    let mut path_index: HashMap<PathBuf, usize> = HashMap::with_capacity(primary_files_len);
    let mut observed_counts = vec![0usize; num_branches];
    let mut any_redacted = false;

    for tuple in primary_tuples {
        if let Some(mut mf) = parse_tuple(tuple, &primary_base, is_files_output) {
            any_redacted |= mf.redacted;
            if !mf.redacted && !mf.is_files_output {
                let mut hit_branches = Vec::new();
                for line in &mf.lines {
                    if let Some((_, true, text)) = parse_agent_line(line) {
                        for (bi, branch) in plan.branches.iter().enumerate() {
                            if branch.matches_line(text) && !hit_branches.contains(&bi) {
                                hit_branches.push(bi);
                            }
                        }
                    }
                }
                for bi in hit_branches {
                    mf.add_branch(bi);
                    observed_counts[bi] += 1;
                }
            }
            let idx = files.len();
            path_index.insert(mf.abs_path.clone(), idx);
            files.push(mf);
        }
    }

    let mut hub_modified = false;
    if !primary_truncated && files.len() <= HUB_MAX_FILES {
        let initial_indices: Vec<usize> = (0..files.len()).collect();
        hub_modified |= promote_and_unclip_hub_files(
            opts,
            &plan,
            &primary_base,
            &mut files,
            &initial_indices,
            &mut observed_counts,
            primary_truncated,
            primary_m,
        );
    }

    let effective_quota = if primary_truncated && primary_files_len < slots && primary_files_len > 0
    {
        2usize.max(primary_files_len / num_branches).min(quota)
    } else {
        quota
    };

    let mut matched_visible = observed_counts.iter().map(|&c| c > 0).collect::<Vec<_>>();
    let mut unmatched_indices = Vec::new();
    let mut probed_any = false;
    let mut probed_branches = 0usize;
    let mut extra_us = 0u64;

    for (bi, branch) in plan.branches.iter().enumerate() {
        let obs = observed_counts[bi];
        let need_probe = obs == 0
            || ((primary_truncated || is_files_output || any_redacted) && obs < effective_quota);
        if !need_probe || probed_branches >= MAX_PROBE_BRANCHES {
            continue;
        }
        probed_any = true;
        probed_branches += 1;
        let sub_opts = sub_opts_for_branch(opts, branch, plan.effective_case, quota.max(2) as u64);
        let sub_reply = query_fn(&sub_opts)?;
        extra_us += sub_reply["us"].as_u64().unwrap_or(0);

        if reply_has_matches(&sub_reply, true) {
            matched_visible[bi] = true;
            let sub_base = reply_base(&sub_reply, scope);
            if let Some(sub_tuples) = sub_reply["f"].as_array() {
                for tuple in sub_tuples {
                    let Some(mut mf) = parse_tuple(tuple, &sub_base, is_files_output) else {
                        continue;
                    };
                    mf.add_branch(bi);
                    if let Some(&existing_idx) = path_index.get(&mf.abs_path) {
                        let existing = &mut files[existing_idx];
                        existing.add_branch(bi);
                        existing.match_count = existing.match_count.max(mf.match_count);
                        existing.redacted |= mf.redacted;
                        if !existing.redacted && !existing.is_files_output {
                            let file_cap = existing.lines.len().max(per_file);
                            existing.lines = merge_file_lines(
                                &existing.lines,
                                &mf.lines,
                                &plan.branches,
                                file_cap,
                            );
                        }
                    } else {
                        let idx = files.len();
                        path_index.insert(mf.abs_path.clone(), idx);
                        files.push(mf);
                    }
                }
            }
        } else if obs == 0 {
            unmatched_indices.push(bi);
        }
    }

    let matched_branch_count = matched_visible.iter().filter(|&&m| m).count();
    let include_hidden =
        opts.hidden || crate::path_contains_dot_component(scope) || scope.is_file();

    let mut unmatched_labels = Vec::new();
    let mut hidden_hits: BTreeMap<String, u64> = BTreeMap::new();
    let mut hidden_probe_complete = true;

    if matched_branch_count >= 1 && !unmatched_indices.is_empty() {
        for &bi in &unmatched_indices {
            unmatched_labels.push(plan.branches[bi].label.clone());
        }
        if !include_hidden {
            for &bi in &unmatched_indices {
                let mut hsub = sub_opts_for_branch(
                    opts,
                    &plan.branches[bi],
                    plan.effective_case,
                    HIDDEN_PROBE_MAX_FILES,
                );
                hsub.hidden = true;
                hsub.output = Output::Files;
                hsub.only_matching = false;
                hsub.context = None;
                hsub.before_context = None;
                hsub.after_context = None;
                match query_fn(&hsub) {
                    Ok(hreply) => {
                        extra_us += hreply["us"].as_u64().unwrap_or(0);
                        let count = hreply["total_matching_files"]
                            .as_u64()
                            .or_else(|| hreply["f"].as_array().map(|a| a.len() as u64))
                            .unwrap_or(0);
                        if count > 0 {
                            hidden_hits.insert(plan.branches[bi].label.clone(), count);
                        } else if hreply.get("cov").and_then(Value::as_str) == Some("building") {
                            hidden_probe_complete = false;
                        }
                    }
                    Err(_) => {
                        hidden_probe_complete = false;
                    }
                }
            }
        }
    }

    let matching_branches_in_files = files
        .iter()
        .flat_map(|f| f.branches.iter().copied())
        .collect::<HashSet<_>>()
        .len();

    // Fast pass-through when nothing was probed, no re-ordering needed, and no diagnostics exist.
    if !probed_any
        && !hub_modified
        && unmatched_labels.is_empty()
        && matching_branches_in_files <= 1
    {
        return Ok(());
    }

    let selected_indices = if matching_branches_in_files >= 2 {
        select_fair_order(&files, num_branches, slots, quota)
    } else {
        (0..files.len().min(slots)).collect()
    };

    if selected_indices.len() <= HUB_MAX_FILES {
        let _ = promote_and_unclip_hub_files(
            opts,
            &plan,
            &primary_base,
            &mut files,
            &selected_indices,
            &mut observed_counts,
            primary_truncated,
            primary_m,
        );
    }

    let mut hm_abs: Vec<(PathBuf, u64, u64)> = Vec::new();
    if let Some(hm) = reply.get("hm").and_then(Value::as_array) {
        for row in hm {
            if let Some(arr) = row.as_array()
                && arr.len() == 3
                && let (Some(dir), Some(m_cnt), Some(f_cnt)) =
                    (arr[0].as_str(), arr[1].as_u64(), arr[2].as_u64())
            {
                let abs = if dir == "." {
                    primary_base.clone()
                } else {
                    primary_base.join(dir)
                };
                hm_abs.push((abs, m_cnt, f_cnt));
            }
        }
    }

    let total_matching_files = primary_total_files.max(files.len() as u64);
    let sum_kept_matches: u64 = selected_indices.iter().map(|&i| files[i].match_count).sum();
    let total_matches = primary_m.max(sum_kept_matches);

    let budget_bytes = (opts.token_budget.unwrap_or(AGENT_TOKEN_BUDGET) * 4) as usize;
    let hint_text = if !unmatched_labels.is_empty() && !include_hidden {
        if !hidden_hits.is_empty() || !hidden_probe_complete {
            Some(HINT_HIDDEN)
        } else {
            Some(HINT_NONE_HIDDEN)
        }
    } else {
        None
    };

    let total_us = reply["us"]
        .as_u64()
        .unwrap_or(0)
        .saturating_add(extra_us)
        .max(started.elapsed().as_micros() as u64);

    let rebuilt = build_final_reply(
        reply,
        scope,
        &files,
        &selected_indices,
        &hm_abs,
        total_matches,
        total_matching_files,
        primary_truncated,
        total_us,
        budget_bytes,
        &unmatched_labels,
        &hidden_hits,
        hint_text,
    );
    *reply = rebuilt;
    Ok(())
}

fn sub_opts_for_branch(
    opts: &GrepOpts,
    branch: &Branch,
    effective_case: &'static str,
    max_files: u64,
) -> GrepOpts {
    let mut sub = opts.clone();
    sub.pattern = Some(branch.pattern.clone());
    sub.patterns.clear();
    sub.auto_regex_literals.clear();
    sub.branch_sources.clear();
    sub.mode = branch.mode;
    sub.case = effective_case;
    sub.explicit_mode = true;
    sub.limit = Some(max_files.clamp(1, 2_000));
    sub.token_budget = Some(SUBQUERY_MAX_TOKEN_BUDGET);
    sub.offset = None;
    sub.stats = false;
    sub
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

fn parse_tuple(tuple: &Value, base: &Path, is_files_output: bool) -> Option<MergedFile> {
    if is_files_output {
        let rel = tuple.as_str()?;
        return Some(MergedFile {
            abs_path: base.join(rel),
            match_count: 1,
            redacted: false,
            lines: Vec::new(),
            branches: Vec::new(),
            is_files_output: true,
            hub_scanned: false,
        });
    }
    let arr = tuple.as_array()?;
    if arr.len() != 3 {
        return None;
    }
    let rel = arr[0].as_str()?;
    let match_count = arr[1].as_u64().unwrap_or(0);
    let raw_lines = arr[2].as_array()?;
    let lines: Vec<String> = raw_lines
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    let redacted = lines.iter().any(|l| l == tier0::REDACTED);
    Some(MergedFile {
        abs_path: base.join(rel),
        match_count,
        redacted,
        lines,
        branches: Vec::new(),
        is_files_output: false,
        hub_scanned: false,
    })
}

fn parse_agent_line(entry: &str) -> Option<(u64, bool, &str)> {
    let digits = entry.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let num = entry[..digits].parse::<u64>().ok()?;
    match entry.as_bytes().get(digits) {
        Some(b':') => Some((num, true, &entry[digits + 1..])),
        Some(b'-') => Some((num, false, &entry[digits + 1..])),
        _ => None,
    }
}

fn merge_file_lines(
    existing: &[String],
    incoming: &[String],
    branches: &[Branch],
    per_file: usize,
) -> Vec<String> {
    let mut by_line: BTreeMap<u64, (bool, String)> = BTreeMap::new();
    for entry in existing.iter().chain(incoming.iter()) {
        if let Some((n, is_match, _)) = parse_agent_line(entry) {
            match by_line.get(&n) {
                Some((true, _)) if !is_match => {}
                _ => {
                    by_line.insert(n, (is_match, entry.clone()));
                }
            }
        }
    }
    if by_line.len() <= per_file {
        return by_line.into_values().map(|(_, s)| s).collect();
    }

    let mut picked: BTreeMap<u64, String> = BTreeMap::new();
    for branch in branches {
        for (&n, (is_match, s)) in &by_line {
            if !*is_match {
                continue;
            }
            if let Some((_, true, text)) = parse_agent_line(s)
                && branch.matches_line(text)
            {
                picked.insert(n, s.clone());
                break;
            }
        }
    }
    for (n, (_, s)) in by_line {
        if picked.len() >= per_file {
            break;
        }
        picked.entry(n).or_insert(s);
    }
    picked.into_values().collect()
}

/// Fair round-robin selection across matching branches up to `quota = max(2, slots / num_branches)`
/// per branch, then fills any remaining slots in original file order.
fn select_fair_order(
    files: &[MergedFile],
    num_branches: usize,
    slots: usize,
    quota: usize,
) -> Vec<usize> {
    if files.is_empty() || slots == 0 {
        return Vec::new();
    }
    let mut queues: Vec<Vec<usize>> = vec![Vec::new(); num_branches];
    for (idx, f) in files.iter().enumerate() {
        for &bi in &f.branches {
            if bi < num_branches {
                queues[bi].push(idx);
            }
        }
    }
    let mut cursors = vec![0usize; num_branches];
    let mut branch_credits = vec![0usize; num_branches];
    let mut picked = vec![false; files.len()];
    let mut selected = Vec::with_capacity(files.len().min(slots));

    for round in 0..quota {
        let mut progressed = false;
        for bi in 0..num_branches {
            if selected.len() >= slots {
                break;
            }
            if branch_credits[bi] > round {
                continue;
            }
            while cursors[bi] < queues[bi].len() {
                let file_idx = queues[bi][cursors[bi]];
                cursors[bi] += 1;
                if picked[file_idx] {
                    continue;
                }
                picked[file_idx] = true;
                selected.push(file_idx);
                for &b in &files[file_idx].branches {
                    if b < num_branches {
                        branch_credits[b] += 1;
                    }
                }
                progressed = true;
                break;
            }
        }
        if !progressed || selected.len() >= slots {
            break;
        }
    }

    for (idx, is_picked) in picked.iter().enumerate() {
        if selected.len() >= slots {
            break;
        }
        if !*is_picked {
            selected.push(idx);
        }
    }
    selected
}

fn common_base_of<'a>(dirs: impl Iterator<Item = &'a Path>) -> Option<PathBuf> {
    let mut base: Option<PathBuf> = None;
    for dir in dirs {
        base = Some(match base {
            None => dir.to_path_buf(),
            Some(cur) => cur
                .components()
                .zip(dir.components())
                .take_while(|(a, b)| a == b)
                .map(|(a, _)| a.as_os_str().to_owned())
                .collect(),
        });
    }
    base
}

fn forward_slashes(s: &str) -> String {
    if cfg!(windows) || s.contains('\\') {
        s.replace('\\', "/")
    } else {
        s.to_owned()
    }
}

fn rel_to_base(path: &Path, base: &Path, is_dir: bool) -> String {
    if base.as_os_str().is_empty() {
        return forward_slashes(&path.to_string_lossy());
    }
    match path.strip_prefix(base) {
        Ok(r) if r.as_os_str().is_empty() => {
            if is_dir {
                ".".to_owned()
            } else {
                path.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| forward_slashes(&path.to_string_lossy()))
            }
        }
        Ok(r) => forward_slashes(&r.to_string_lossy()),
        Err(_) => forward_slashes(&path.to_string_lossy()),
    }
}

fn tuple_for_file(f: &MergedFile, base: &Path) -> Value {
    let rel = rel_to_base(&f.abs_path, base, false);
    if f.is_files_output {
        return rel.into();
    }
    let lines: Vec<Value> = f.lines.iter().cloned().map(Value::from).collect();
    json!([rel, f.match_count, lines])
}

#[allow(clippy::too_many_arguments)]
fn build_final_reply(
    primary: &Value,
    scope: &Path,
    files: &[MergedFile],
    selected: &[usize],
    hm_abs: &[(PathBuf, u64, u64)],
    total_matches: u64,
    total_matching_files: u64,
    primary_truncated: bool,
    total_us: u64,
    budget_bytes: usize,
    unmatched_labels: &[String],
    hidden_hits: &BTreeMap<String, u64>,
    hint_text: Option<&str>,
) -> Value {
    let maybe_hm = primary_truncated && !hm_abs.is_empty();
    let provisional_base = common_base_of(
        selected
            .iter()
            .filter_map(|&idx| files[idx].abs_path.parent())
            .chain(
                maybe_hm
                    .then_some(hm_abs.iter().map(|(d, _, _)| d.as_path()))
                    .into_iter()
                    .flatten(),
            ),
    )
    .filter(|b| !b.as_os_str().is_empty())
    .unwrap_or_else(|| reply_base(primary, scope));
    let base_str = provisional_base.to_string_lossy().into_owned();

    let mut overhead = base_str.len() + 96;
    if !unmatched_labels.is_empty() {
        overhead += serde_json::to_string(unmatched_labels).map_or(0, |s| s.len() + 24);
    }
    if !hidden_hits.is_empty() {
        overhead += serde_json::to_string(hidden_hits).map_or(0, |s| s.len() + 24);
    }
    if let Some(h) = hint_text {
        overhead += h.len() + 12;
    }

    let mut used = overhead;
    let mut kept_indices: Vec<usize> = Vec::with_capacity(selected.len());
    let mut tuples: Vec<Value> = Vec::with_capacity(selected.len());
    let mut truncated = primary_truncated || selected.len() < files.len();

    for &idx in selected {
        let tuple = tuple_for_file(&files[idx], &provisional_base);
        let len = serde_json::to_string(&tuple).map_or(0, |s| s.len()) + 1;
        if used + len <= budget_bytes {
            used += len;
            tuples.push(tuple);
            kept_indices.push(idx);
            continue;
        }
        truncated = true;
        if tuples.is_empty()
            && let Value::Array(mut parts) = tuple
            && parts.len() == 3
            && let Value::Array(lines) = parts.pop().unwrap_or_default()
        {
            let mut kept_lines = Vec::new();
            let mut size = used + 32;
            for line in lines {
                let l = serde_json::to_string(&line).map_or(0, |s| s.len()) + 1;
                if !kept_lines.is_empty() && size + l > budget_bytes {
                    break;
                }
                size += l;
                kept_lines.push(line);
            }
            parts.push(kept_lines.into());
            tuples.push(Value::Array(parts));
            kept_indices.push(idx);
        }
        break;
    }

    let final_total_files = total_matching_files.max(kept_indices.len() as u64);
    if final_total_files > kept_indices.len() as u64 {
        truncated = true;
    }

    let emit_hm = truncated && !hm_abs.is_empty();
    let final_base = common_base_of(
        kept_indices
            .iter()
            .filter_map(|&idx| files[idx].abs_path.parent())
            .chain(
                emit_hm
                    .then_some(hm_abs.iter().map(|(d, _, _)| d.as_path()))
                    .into_iter()
                    .flatten(),
            ),
    )
    .filter(|b| !b.as_os_str().is_empty())
    .unwrap_or_else(|| provisional_base.clone());

    if final_base != provisional_base {
        for (tuple, &idx) in tuples.iter_mut().zip(&kept_indices) {
            let new_rel = rel_to_base(&files[idx].abs_path, &final_base, false);
            match tuple {
                Value::String(s) => *s = new_rel,
                Value::Array(parts) if !parts.is_empty() => {
                    parts[0] = Value::String(new_rel);
                }
                _ => {}
            }
        }
    }

    let mut out = Map::new();
    out.insert("b".into(), final_base.to_string_lossy().into_owned().into());
    out.insert("m".into(), total_matches.into());
    out.insert("total_matching_files".into(), final_total_files.into());
    if let Some(stats) = primary.get("stats") {
        out.insert("stats".into(), stats.clone());
    }
    out.insert("us".into(), total_us.into());
    out.insert("f".into(), tuples.into());
    if truncated {
        out.insert("trunc".into(), true.into());
    }
    if let Some(cov) = primary.get("cov") {
        out.insert("cov".into(), cov.clone());
    }
    if let Some(sr) = primary.get("sr") {
        out.insert("sr".into(), sr.clone());
    }
    if primary.get("tier0") == Some(&Value::Bool(true)) {
        out.insert("tier0".into(), true.into());
    }
    if let Some(acct) = primary.get(crate::epistemic_cert::INTERNAL_ACCT_KEY) {
        out.insert(
            crate::epistemic_cert::INTERNAL_ACCT_KEY.into(),
            acct.clone(),
        );
    }
    if hint_text.is_none()
        && let Some(hid_hint) = primary.get("hidden_matching_files_hint")
    {
        out.insert("hidden_matching_files_hint".into(), hid_hint.clone());
    }
    if !unmatched_labels.is_empty() {
        out.insert("unmatched_branches".into(), json!(unmatched_labels));
    }
    if !hidden_hits.is_empty() {
        out.insert("hidden_branch_hits".into(), json!(hidden_hits));
    }
    if let Some(h) = hint_text {
        out.insert("hint".into(), h.into());
    }

    if emit_hm {
        let mut hm_vals: Vec<Value> = hm_abs
            .iter()
            .map(|(dir, m_cnt, f_cnt)| json!([rel_to_base(dir, &final_base, true), m_cnt, f_cnt]))
            .collect();
        let current_len =
            serde_json::to_string(&Value::Object(out.clone())).map_or(usize::MAX, |s| s.len());
        while !hm_vals.is_empty()
            && current_len + 6 + serde_json::to_string(&hm_vals).map_or(usize::MAX, |s| s.len())
                > budget_bytes
        {
            hm_vals.pop();
        }
        if !hm_vals.is_empty() {
            out.insert("hm".into(), hm_vals.into());
        }
    }

    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grep::parse_grep_args;

    fn agent_opts(args: &[&str]) -> GrepOpts {
        let v: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let mut o = parse_grep_args(&v).unwrap().expect("opts");
        o.agent = true;
        o
    }

    #[test]
    fn parses_simple_alternation_and_multi_e_patterns() {
        let plan =
            BranchPlan::from_opts(&agent_opts(&["AUTH_BYPASS|LEGACY_TLS"])).expect("2 branches");
        assert_eq!(plan.branches.len(), 2);
        assert_eq!(plan.branches[0].label, "AUTH_BYPASS");
        assert_eq!(plan.branches[1].label, "LEGACY_TLS");
        assert_eq!(plan.branches[0].mode, "literal");
        assert_eq!(plan.effective_case, "sensitive");

        let plan_e =
            BranchPlan::from_opts(&agent_opts(&["-e", "alpha", "-e", "beta", "-e", "gamma"]))
                .expect("3 -e branches");
        assert_eq!(plan_e.branches.len(), 3);
        assert_eq!(plan_e.effective_case, "insensitive");

        let plan_ee = BranchPlan::from_opts(&agent_opts(&["-E", "-e", "sym_a", "-e", "sym_b"]))
            .expect("-E -e branches");
        assert_eq!(plan_ee.branches.len(), 2);
        assert_eq!(plan_ee.branches[0].label, "sym_a");

        let plan_dots =
            BranchPlan::from_opts(&agent_opts(&["app.toml|config.yaml"])).expect("dot literals");
        assert_eq!(plan_dots.branches[0].mode, "regex");

        let plan_ten =
            BranchPlan::from_opts(&agent_opts(&["a|b|c|d|e|f|g|h|i|j"])).expect("10 branches");
        assert_eq!(plan_ten.branches.len(), 10);

        for accept_re in [
            &["[a-z]+|foo"][..],
            &["foo.*|bar"],
            &["a+|b"],
            &["^a|b$"],
            &["AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]+|hf_[A-Za-z0-9]{10,}|token"],
        ] {
            assert!(
                BranchPlan::from_opts(&agent_opts(accept_re)).is_some(),
                "{accept_re:?} should branch-split (#179)"
            );
        }

        let twenty_six = (1..=26)
            .map(|i| format!("b{i}"))
            .collect::<Vec<_>>()
            .join("|");
        for reject in [
            &["single_pattern"][..],
            &["-F", "a|b"],
            &["-w", "a|b"],
            &["-v", "a|b"],
            &["-c", "a|b"],
            &["(a|b)|c"],
            &["foo(bar|baz)"],
            &["a*|b"],
            &["[unclosed|b"],
            &["a||b"],
            &[twenty_six.as_str()],
            &[r"a\|b"],
        ] {
            assert!(
                BranchPlan::from_opts(&agent_opts(reject)).is_none(),
                "{reject:?} must not branch-split"
            );
        }
    }

    #[test]
    fn smart_case_stays_consistent_across_mixed_case_branches() {
        let plan = BranchPlan::from_opts(&agent_opts(&["AUTH_BYPASS|lowercase_sym"])).unwrap();
        assert_eq!(plan.effective_case, "sensitive");
        assert!(plan.branches[1].matches_line("let x = lowercase_sym;"));
        assert!(!plan.branches[1].matches_line("let x = LOWERCASE_SYM;"));
    }

    #[test]
    fn fair_round_robin_gives_quota_to_starved_branch_and_reports_unmatched() {
        let dir = PathBuf::from("/repo");
        let opts = agent_opts(&["SYM_A|SYM_B|SYM_C", "."]);
        let mut primary = json!({
            "b": "/repo/noisy",
            "m": 31,
            "total_matching_files": 31,
            "us": 50,
            "trunc": true,
            "f": (0..25).map(|i| json!([format!("a_{i:02}.rs"), 1, ["1:SYM_A();"]])).collect::<Vec<_>>()
        });

        apply(&opts, &dir, &mut primary, |sub| {
            let pat = sub.pattern.as_deref().unwrap_or("");
            if pat == "SYM_B" && !sub.hidden {
                Ok(json!({
                    "b": "/repo/rare",
                    "m": 1,
                    "total_matching_files": 1,
                    "us": 20,
                    "f": [["b_01.rs", 1, ["7:SYM_B();"]]]
                }))
            } else if pat == "SYM_C" && sub.hidden {
                Ok(json!({
                    "b": "/repo/.config",
                    "m": 1,
                    "total_matching_files": 1,
                    "us": 15,
                    "f": ["c.toml"]
                }))
            } else {
                Ok(json!({"b": "/repo", "m": 0, "total_matching_files": 0, "us": 10, "f": []}))
            }
        })
        .unwrap();

        assert_eq!(primary["b"], "/repo");
        let f = primary["f"].as_array().unwrap();
        assert_eq!(f.len(), 25);
        assert_eq!(f[0][0], "noisy/a_00.rs");
        assert_eq!(f[1][0], "rare/b_01.rs");
        assert_eq!(primary["unmatched_branches"], json!(["SYM_C"]));
        assert_eq!(primary["hidden_branch_hits"], json!({"SYM_C": 1}));
        assert!(primary["hint"].as_str().unwrap().contains("-."));
    }

    #[test]
    fn merges_same_file_lines_without_dropping_starved_branch() {
        let dir = PathBuf::from("/repo");
        let opts = agent_opts(&["SYM_A|SYM_B", "."]);
        let mut primary = json!({
            "b": "/repo",
            "m": 11,
            "total_matching_files": 1,
            "us": 10,
            "f": [["big.rs", 11, ["1:SYM_A 1", "2:SYM_A 2", "3:SYM_A 3"]]]
        });
        apply(&opts, &dir, &mut primary, |sub| {
            if sub.pattern.as_deref() == Some("SYM_B") && !sub.hidden {
                Ok(json!({
                    "b": "/repo",
                    "m": 1,
                    "total_matching_files": 1,
                    "us": 5,
                    "f": [["big.rs", 1, ["50:SYM_B 50"]]]
                }))
            } else {
                Ok(json!({"b": "/repo", "m": 0, "total_matching_files": 0, "us": 5, "f": []}))
            }
        })
        .unwrap();

        let lines = primary["f"][0][2].as_array().unwrap();
        assert_eq!(lines.len(), 3);
        assert!(lines.contains(&json!("50:SYM_B 50")), "{lines:?}");
        assert!(primary.get("unmatched_branches").is_none());
    }

    #[test]
    fn probes_all_12_branches_when_noisy_branch_1_dominates_primary_reply() {
        let dir = PathBuf::from("/repo");
        let branches: Vec<String> = (1..=12).map(|i| format!("BR_SYM_{i:02}")).collect();
        let joined = branches.join("|");
        let opts = agent_opts(&[&joined, "."]);
        let mut primary = json!({
            "b": "/repo",
            "m": 41,
            "total_matching_files": 36,
            "us": 50,
            "trunc": true,
            "f": (0..25)
                .map(|i| json!([format!("noisy/n_{i:02}.rs"), 1, ["1:BR_SYM_01();"]]))
                .collect::<Vec<_>>()
        });

        apply(&opts, &dir, &mut primary, |sub| {
            let pat = sub.pattern.as_deref().unwrap_or("");
            if let Some(num_s) = pat.strip_prefix("BR_SYM_")
                && let Ok(idx) = num_s.parse::<usize>()
                && (2..=12).contains(&idx)
                && !sub.hidden
            {
                return Ok(json!({
                    "b": "/repo",
                    "m": 1,
                    "total_matching_files": 1,
                    "us": 10,
                    "f": [[format!("rare/b_{idx:02}.rs"), 1, [format!("{idx}:BR_SYM_{idx:02}();")]]]
                }));
            }
            Ok(json!({"b": "/repo", "m": 0, "total_matching_files": 0, "us": 5, "f": []}))
        })
        .unwrap();

        assert!(
            primary.get("unmatched_branches").is_none(),
            "unexpected unmatched_branches: {primary}"
        );
        let rendered = serde_json::to_string(&primary["f"]).unwrap();
        for idx in 1..=12 {
            let needle = format!("BR_SYM_{idx:02}");
            assert!(
                rendered.contains(&needle),
                "missing branch {needle} in scheduled files: {rendered}"
            );
        }
    }
}
