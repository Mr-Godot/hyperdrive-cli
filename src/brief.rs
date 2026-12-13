//! `EXP-W22-3`: 1-call zero-embedding task kickoff capsule (`hyp brief "<TICKET>" [--budget 1600]`,
//! alias `hyp context`). Fuses `## DEFS` (`55%`), `## BLAST` (`25%`), `## TESTS` (`12%`), and
//! `## CONFIG_AND_RECENT` (`8%`) over one shared `HelperClient` socket.

use crate::blast::{self, BlastOpts};
use crate::client::{self, HelperClient};
use crate::grep::micro_line;
use crate::pack::{self, PackOpts};
use crate::slice::{classify_sensitive_file, redact_secret_line};
use crate::toon_sigil::{safe_rel, sanitize_line, split_agent_line};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const DEFAULT_BUDGET: usize = 1_600;
const MAX_READ_BYTES: u64 = 4 * 1024 * 1024;
const MAX_TEST_SLICE_LINES: usize = 12;
const PROSE_STOPS: &str = "please update service change ticket ensure broken failing across caller \
    module system require parameter field handle support feature implement refactor modify report";

#[derive(Debug, Clone)]
pub struct BriefOpts {
    pub raw_terms: Vec<String>,
    pub dir: PathBuf,
    pub budget: usize,
    pub json: bool,
    pub agent: bool,
    pub auto_agent: bool,
    pub toon: bool,
    pub no_wait: bool,
}

pub fn brief_help_text(prog: &str) -> String {
    format!(
        "{prog} brief (alias: context) - 1-call zero-embedding task kickoff capsule\n\
         USAGE: {prog} brief [FLAGS] \"<TICKET>\" [DIR]\n\
         FLAGS: -b/--budget <TOK> (1600, 200..=8000), -d/--dir <DIR>, -j/--json, -a/--agent, --no-wait"
    )
}

pub fn clause_can_end_before_plus(body: &[String]) -> bool {
    let (mut i, mut has_word) = (1usize, false);
    while i < body.len() {
        let a = body[i].as_str();
        if a == "--" {
            return has_word || i + 1 < body.len();
        }
        if matches!(a, "-b" | "--budget" | "-d" | "--dir" | "--scope") {
            if i + 1 >= body.len() {
                return false;
            }
            i += 2;
            continue;
        }
        has_word |= !(a.starts_with('-') && a.len() > 1);
        i += 1;
    }
    has_word
}

pub fn parse_brief_args(args: &[String]) -> Result<Option<BriefOpts>, String> {
    parse_brief_args_at(args, Path::new("."))
}

pub fn parse_brief_args_at(args: &[String], cwd: &Path) -> Result<Option<BriefOpts>, String> {
    let mut budget = DEFAULT_BUDGET;
    let mut explicit_dir: Option<String> = None;
    let mut json = false;
    let mut agent = false;
    let mut no_wait = false;
    let mut pos: Vec<String> = Vec::new();
    let mut after_ddash = false;
    let mut i = 0usize;

    while i < args.len() {
        let a = args[i].as_str();
        if after_ddash {
            pos.push(args[i].clone());
            i += 1;
            continue;
        }
        let next = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match a {
            "--" => after_ddash = true,
            "-h" | "--help" => return Ok(None),
            "-j" | "--json" => json = true,
            "-a" | "--agent" => agent = true,
            "--no-wait" => no_wait = true,
            "-b" | "--budget" => {
                let raw = next(&mut i, a)?;
                budget = raw
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("invalid {a} value: '{raw}' (expected integer)"))?
                    .clamp(200, 8_000);
            }
            s if s.starts_with("--budget=") => {
                let raw = &s["--budget=".len()..];
                budget = raw
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --budget value: '{raw}' (expected integer)"))?
                    .clamp(200, 8_000);
            }
            "-d" | "--dir" | "--scope" => explicit_dir = Some(next(&mut i, a)?),
            s if s.starts_with("--dir=") => {
                explicit_dir = Some(s["--dir=".len()..].to_owned());
            }
            s if s.starts_with("--scope=") => {
                explicit_dir = Some(s["--scope=".len()..].to_owned());
            }
            s if s.starts_with("-b")
                && s.len() > 2
                && s[2..].bytes().all(|b| b.is_ascii_digit()) =>
            {
                budget = s[2..]
                    .parse::<usize>()
                    .map_err(|_| format!("invalid -b value: '{}'", &s[2..]))?
                    .clamp(200, 8_000);
            }
            s if s.starts_with('-') && s.len() > 1 => {
                if !pos.is_empty() || s == "->" {
                    pos.push(args[i].clone());
                } else {
                    return Err(format!("unknown brief flag: {s}"));
                }
            }
            _ => pos.push(args[i].clone()),
        }
        i += 1;
    }

    if explicit_dir.is_none()
        && pos.len() >= 2
        && crate::resolve_at(cwd, pos.last().unwrap()).is_dir()
    {
        explicit_dir = pos.pop();
    }
    let joined = pos.join(" ");
    if joined.trim().is_empty() || pack::extract_terms(std::slice::from_ref(&joined)).is_empty() {
        return Err("missing TASK_WORDS (see 'brief --help')".into());
    }
    let dir = crate::canonical_dir_at(cwd, explicit_dir.as_deref().unwrap_or("."))?;
    Ok(Some(BriefOpts {
        raw_terms: vec![joined],
        dir,
        budget,
        json,
        agent,
        auto_agent: false,
        toon: true,
        no_wait,
    }))
}

/// Extracts `4x` identifier/path-boosted terms (`<= 8`) and explicit symbol names from tickets.
pub fn extract_brief_query(raw_words: &[String]) -> (Vec<String>, Vec<String>) {
    let mut scores: HashMap<String, (u32, usize)> = HashMap::new();
    let (mut syms, mut seq) = (Vec::new(), 0usize);
    let exts = [
        ".rs", ".ts", ".tsx", ".js", ".py", ".go", ".c", ".h", ".toml",
    ];
    for raw in raw_words {
        for tok in raw.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '/' | '.'))
        {
            let t = tok.trim_matches('.');
            if t.len() < 2 {
                continue;
            }
            let pathish = t.contains('/') || exts.iter().any(|e| t.ends_with(e));
            let ident_chars = t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            let mixed = t.bytes().any(|b| b.is_ascii_uppercase())
                && t.bytes().any(|b| b.is_ascii_lowercase());
            let is_ident = !pathish
                && ident_chars
                && t.len() >= 3
                && (t.contains('_')
                    || (mixed && !t.bytes().skip(1).all(|b| b.is_ascii_lowercase())));
            if is_ident && !syms.iter().any(|s| s == t) {
                syms.push(t.to_owned());
            }
            let w = if is_ident || pathish { 4u32 } else { 1u32 };
            let src = if pathish {
                let skip = [
                    "", "src", "crates", "services", "apps", "tests", "test", "lib",
                ];
                t.split('/')
                    .filter(|p| !skip.contains(p))
                    .map(|p| p.split('.').next().unwrap_or(p))
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                t.to_owned()
            };
            for term in pack::extract_terms(&[src]) {
                if w == 1 && PROSE_STOPS.split(' ').any(|sw| sw == term) {
                    continue;
                }
                let e = scores.entry(term).or_insert_with(|| {
                    seq += 1;
                    (0, seq)
                });
                e.0 = e.0.saturating_add(w);
            }
        }
    }
    let mut ranked: Vec<_> = scores.into_iter().map(|(k, (w, o))| (k, w, o)).collect();
    ranked.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.0.len().cmp(&a.0.len()))
            .then_with(|| a.2.cmp(&b.2))
    });
    ranked.truncate(8);
    let mut terms: Vec<String> = ranked.into_iter().map(|(k, _, _)| k).collect();
    if terms.is_empty() {
        terms = pack::extract_terms(raw_words);
    }
    (terms, syms)
}

fn is_test_rel(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    [
        "tests/",
        "test/",
        "__tests__/",
        "_test.",
        ".test.",
        ".spec.",
    ]
    .iter()
    .any(|k| low.contains(k))
}

fn is_script_or_tooling_rel(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    let norm = low.trim_start_matches("./");
    [
        "scripts/", "ci/", ".github/", "tools/", "bench/", "benches/",
    ]
    .iter()
    .any(|p| norm.starts_with(p) || norm.contains(&format!("/{p}")))
}

fn ticket_explicitly_targets_rel(raw_terms: &[String], rel: &str) -> bool {
    let rel_low = rel.to_ascii_lowercase();
    let fname_low = Path::new(rel)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if fname_low.len() < 4 {
        return false;
    }
    raw_terms.iter().any(|w| {
        let low = w.to_ascii_lowercase();
        low.contains(&rel_low) || low.contains(&fname_low)
    })
}

fn has_decl_in_packed_lines(lines: &[String]) -> bool {
    let prefs = [
        "pub(crate) ",
        "pub(super) ",
        "pub ",
        "export default ",
        "export ",
        "async ",
        "unsafe ",
    ];
    let kws = [
        "trait ",
        "struct ",
        "enum ",
        "const ",
        "static ",
        "type ",
        "fn ",
        "interface ",
        "class ",
        "def ",
        "func ",
        "function ",
    ];
    lines.iter().any(|l| {
        let mut s = split_agent_line(l).map_or(l.as_str(), |(_, _, r)| r).trim();
        for p in prefs {
            s = s.strip_prefix(p).unwrap_or(s);
        }
        kws.iter().any(|kw| s.starts_with(kw))
    })
}

fn rank_packed_files<'a>(
    files: &'a [pack::PackedFile],
    raw_terms: &[String],
) -> Vec<(&'a pack::PackedFile, f64, u8)> {
    let mut ranked: Vec<(&pack::PackedFile, f64, u8, usize)> = files
        .iter()
        .enumerate()
        .map(|(idx, f)| {
            let is_script = is_script_or_tooling_rel(&f.path);
            let is_test = is_test_rel(&f.path);
            let explicit_script = is_script && ticket_explicitly_targets_rel(raw_terms, &f.path);
            let (tier, path_mult) = if is_script && !explicit_script {
                (2u8, 0.25)
            } else if is_test && !is_script {
                (1u8, 0.55)
            } else {
                (0u8, 1.0)
            };
            let decl_mult = if has_decl_in_packed_lines(&f.lines) {
                1.15
            } else {
                0.45
            };
            (f, f.score * path_mult * decl_mult, tier, idx)
        })
        .collect();
    ranked.sort_by(|a, b| {
        a.2.cmp(&b.2)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| a.3.cmp(&b.3))
    });
    ranked
        .into_iter()
        .map(|(f, adj, tier, _)| (f, adj, tier))
        .collect()
}

fn collect_sig_param_names(sig_after_kw: &str, out: &mut HashSet<String>) {
    let Some(open) = sig_after_kw.find('(') else {
        return;
    };
    let tail = &sig_after_kw[open + 1..];
    let Some(close) = tail.find(')') else {
        return;
    };
    let inner = &tail[..close];
    for seg in inner.split(',') {
        let s = seg.trim();
        if s.is_empty() || s.starts_with('&') || s == "self" || s == "mut self" || s == "cls" {
            continue;
        }
        if let Some((lhs, _)) = s.split_once(':') {
            let name = lhs
                .split_whitespace()
                .last()
                .unwrap_or("")
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
            if name.len() >= 3 && !matches!(name, "self" | "Self" | "mut" | "ref") {
                out.insert(name.to_owned());
            }
        } else {
            let toks: Vec<&str> = s.split_whitespace().collect();
            let cand = if toks.len() == 1 {
                toks[0]
            } else {
                toks.first().copied().unwrap_or("")
            };
            let name = cand.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
            if name.len() >= 3 && !matches!(name, "self" | "Self" | "mut" | "ref") {
                out.insert(name.to_owned());
            }
        }
    }
}

fn sanitize_code_line_preserve_indent(raw: &str) -> (String, bool) {
    let expanded = if raw.contains('\t') {
        raw.replace('\t', "    ")
    } else {
        raw.to_owned()
    };
    let trimmed_end = expanded.trim_end_matches(['\r', '\n']);
    let red = redact_secret_line(trimmed_end);
    let (clean, alt) = sanitize_line(&red);
    if clean.len() <= 240 {
        return (clean.into_owned(), alt);
    }
    let mut end = 237;
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    (format!("{}...", &clean[..end]), true)
}

fn pick_primary_symbols(
    explicit: &[String],
    terms: &[String],
    files: &[&pack::PackedFile],
) -> Vec<String> {
    let mut cands: HashMap<String, (u32, usize)> = HashMap::new();
    let mut seq = 0usize;
    let mut add = |sym: &str, bonus: u32| {
        if sym.len() < 3
            || matches!(
                sym,
                "new" | "main" | "default" | "test" | "tests" | "self" | "Self"
            )
        {
            return;
        }
        let e = cands.entry(sym.to_owned()).or_insert_with(|| {
            seq += 1;
            (0, seq)
        });
        e.0 = e.0.saturating_add(bonus);
    };
    let has_non_script = files.iter().any(|f| !is_script_or_tooling_rel(&f.path));
    let scan_files: Vec<&pack::PackedFile> = files
        .iter()
        .copied()
        .filter(|f| !has_non_script || !is_script_or_tooling_rel(&f.path))
        .collect();

    let mut decl_syms: HashSet<String> = HashSet::new();
    let mut param_syms: HashSet<String> = HashSet::new();
    let mut in_files_syms: HashSet<String> = HashSet::new();

    for s in explicit {
        let in_defs = scan_files
            .iter()
            .any(|f| f.lines.iter().any(|l| l.contains(s.as_str())));
        if in_defs {
            in_files_syms.insert(s.clone());
        }
        add(s, if in_defs { 14 } else { 3 });
    }
    let prefs = [
        "pub(crate) ",
        "pub(super) ",
        "pub ",
        "export default ",
        "export ",
        "async ",
        "unsafe ",
    ];
    let kws = [
        "trait ",
        "struct ",
        "enum ",
        "const ",
        "static ",
        "type ",
        "fn ",
        "interface ",
        "class ",
        "def ",
        "func ",
        "function ",
    ];
    let fn_kws = ["fn ", "def ", "func ", "function "];
    for f in &scan_files {
        let test_file = is_test_rel(&f.path);
        let mut seen_in_file: HashSet<String> = HashSet::new();
        for l in &f.lines {
            let code = split_agent_line(l).map_or(l.as_str(), |(_, _, r)| r).trim();
            if !test_file {
                let mut s = code;
                for p in prefs {
                    s = s.strip_prefix(p).unwrap_or(s);
                }
                for kw in kws {
                    if let Some(rest) = s.strip_prefix(kw) {
                        let id: String = rest
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        if id.len() >= 3 {
                            decl_syms.insert(id.clone());
                            in_files_syms.insert(id.clone());
                            add(&id, 10);
                        }
                        if fn_kws.contains(&kw) {
                            collect_sig_param_names(rest, &mut param_syms);
                        }
                    }
                }
            }
            for tok in code.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                if tok.len() < 4 {
                    continue;
                }
                let mixed = tok.bytes().any(|b| b.is_ascii_uppercase())
                    && tok.bytes().any(|b| b.is_ascii_lowercase())
                    && !tok.bytes().skip(1).all(|b| b.is_ascii_lowercase());
                if (tok.contains('_') || mixed) && seen_in_file.insert(tok.to_owned()) {
                    in_files_syms.insert(tok.to_owned());
                    let low = tok.to_ascii_lowercase();
                    let hits = terms.iter().filter(|t| low.contains(t.as_str())).count() as u32;
                    if hits > 0 {
                        add(tok, 4 + hits * 2);
                    }
                }
            }
        }
    }
    let has_decl_cand = cands.keys().any(|k| decl_syms.contains(k));
    if has_decl_cand {
        cands.retain(|k, _| {
            decl_syms.contains(k) || (!param_syms.contains(k) && in_files_syms.contains(k))
        });
    }
    let mut ranked: Vec<_> = cands.into_iter().map(|(k, (w, o))| (k, w, o)).collect();
    ranked.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.0.len().cmp(&a.0.len()))
            .then_with(|| a.2.cmp(&b.2))
    });
    ranked.truncate(2);
    ranked.into_iter().map(|(k, _, _)| k).collect()
}

#[derive(Default)]
struct FileLineCache {
    files: HashMap<String, Option<Vec<String>>>,
}

impl FileLineCache {
    fn load<'a>(&'a mut self, dir: &Path, rel: &str) -> Option<&'a [String]> {
        if !self.files.contains_key(rel) {
            let loaded = read_raw_lf_lines(dir, rel);
            self.files.insert(rel.to_owned(), loaded);
        }
        self.files.get(rel).and_then(|v| v.as_deref())
    }

    fn span_hash(&mut self, dir: &Path, rel: &str, start: u64, end: u64) -> String {
        if start == 0 || end < start {
            return String::new();
        }
        let Some(lines) = self.load(dir, rel) else {
            return String::new();
        };
        let lo = (start as usize).saturating_sub(1);
        let hi = end as usize;
        if lo >= hi || hi > lines.len() {
            return String::new();
        }
        if !lines[lo..hi].iter().all(|l| redact_secret_line(l) == *l) {
            return String::new();
        }
        crate::patch_check::range_hash(&lines[lo..hi])
    }
}

fn read_raw_lf_lines(dir: &Path, rel: &str) -> Option<Vec<String>> {
    if pack::is_secret_rel(rel) {
        return None;
    }
    let full = dir.join(rel);
    if classify_sensitive_file(&full) {
        return None;
    }
    let meta = fs::symlink_metadata(&full).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_READ_BYTES {
        return None;
    }
    let bytes = fs::read(&full).ok()?;
    if bytes[..bytes.len().min(8192)].contains(&0) {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes);
    Some(
        text.lines()
            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_owned())
            .collect(),
    )
}

#[derive(Clone)]
struct BlastRow {
    path: String,
    line: u64,
    hash8: String,
    text: String,
}

impl BlastRow {
    fn render(&self, include_hash: bool) -> String {
        let p = safe_rel(&self.path, None);
        if include_hash && !self.hash8.is_empty() {
            format!("{p}:{}@{}: {}", self.line, self.hash8, self.text)
        } else {
            format!("{p}:{}: {}", self.line, self.text)
        }
    }
}

struct BlastSummary {
    impls: Vec<BlastRow>,
    callers: Vec<BlastRow>,
    total_callers: usize,
    tests: Vec<BlastRow>,
    exact: bool,
    redacted: usize,
}

struct DefBlock {
    path: String,
    score: f64,
    start: u64,
    end: u64,
    total_lines: u64,
    hash8: String,
    header: String,
    lines: Vec<String>,
}

struct TestBlock {
    path: String,
    start: u64,
    end: u64,
    total_lines: u64,
    hash8: String,
    header: String,
    lines: Vec<String>,
}

fn probe_blast_symbols(
    syms: &[String],
    dir: &Path,
    no_wait: bool,
    shared: &mut Option<HelperClient>,
    tried: &mut bool,
    cache: &mut FileLineCache,
) -> BlastSummary {
    let (mut impls, mut callers, mut tests, mut exact, mut red, mut total_callers) =
        (Vec::new(), Vec::new(), Vec::new(), true, 0usize, 0usize);
    let (mut si, mut sc, mut st) = (HashSet::new(), HashSet::new(), HashSet::new());
    for sym in syms {
        let opts = BlastOpts {
            raw_symbol: sym.clone(),
            symbol: sym.clone(),
            qualifier: None,
            scope: dir.to_path_buf(),
            depth: 1,
            exts: Vec::new(),
            globs: Vec::new(),
            hidden: false,
            include_artifacts: false,
            no_wait,
            json: true,
            agent: true,
            auto_agent: false,
            toon: false,
            budget_tokens: None,
        };
        let mut buf = Vec::new();
        if blast::run_blast_with_client("hyp", opts, &mut buf, false, shared, tried).is_err() {
            continue;
        }
        let Ok(v) = serde_json::from_slice::<Value>(&buf) else {
            continue;
        };
        exact &= v["exact"].as_bool().unwrap_or(true);
        let mut build_row = |it: &Value, is_impl: bool| -> Option<BlastRow> {
            let p = it["path"].as_str()?;
            if it["redacted"] == true
                || pack::is_secret_rel(p)
                || classify_sensitive_file(&dir.join(p))
            {
                return None;
            }
            let raw_t = redact_secret_line(it["text"].as_str().unwrap_or(""));
            let txt = micro_line(&sanitize_line(&raw_t).0, 120);
            let ln = it["line"].as_u64().unwrap_or(0);
            let multi_impl_slice = is_impl
                && it.get("slice_start").and_then(Value::as_u64).is_some()
                && (it.get("slice_start").and_then(Value::as_u64) != Some(ln)
                    || it.get("slice_end").and_then(Value::as_u64) != Some(ln));
            let hash8 = if !multi_impl_slice
                && let Some(h) = it
                    .get("hash8")
                    .or_else(|| it.get("hash"))
                    .and_then(Value::as_str)
                && !h.is_empty()
            {
                h.to_owned()
            } else if ln > 0 {
                cache.span_hash(dir, p, ln, ln)
            } else {
                String::new()
            };
            Some(BlastRow {
                path: p.to_owned(),
                line: ln,
                hash8,
                text: txt,
            })
        };
        for it in v["impl"]["items"].as_array().into_iter().flatten() {
            if let Some(row) = build_row(it, true)
                && si.insert((row.path.clone(), row.line))
            {
                impls.push(row);
            }
        }
        let mut add = |b: &Value, is_test: bool| {
            let items = b["items"].as_array();
            if !is_test {
                let bucket_cnt = b["count"]
                    .as_u64()
                    .map_or_else(|| items.map_or(0, Vec::len), |n| n as usize);
                total_callers = total_callers.saturating_add(bucket_cnt);
            }
            for it in items.into_iter().flatten() {
                if it["redacted"] == true {
                    red += 1;
                    continue;
                }
                if let Some(row) = build_row(it, false) {
                    let key = (row.path.clone(), row.line);
                    if is_test {
                        if st.insert(key) {
                            tests.push(row);
                        }
                    } else if sc.insert(key) {
                        callers.push(row);
                    }
                }
            }
        };
        add(&v["in"], false);
        add(&v["test"], true);
        for mc in v["method_calls"].as_array().into_iter().flatten() {
            add(&mc["in"], false);
            add(&mc["test"], true);
        }
    }
    BlastSummary {
        impls,
        callers,
        total_callers,
        tests,
        exact,
        redacted: red,
    }
}

fn discover_verify_script(
    scope: &Path,
    terms: &[String],
    test_paths: &[String],
    def_paths: &[String],
) -> Option<String> {
    let mut keywords: HashSet<String> = HashSet::new();
    for t in terms {
        if t.len() >= 3 {
            keywords.insert(t.to_ascii_lowercase());
        }
    }
    let mut target_basenames: Vec<String> = Vec::new();
    for rel in test_paths.iter().chain(def_paths.iter()) {
        if let Some(fname) = Path::new(rel).file_name().and_then(|n| n.to_str()) {
            let low_name = fname.to_ascii_lowercase();
            if !target_basenames.contains(&low_name) {
                target_basenames.push(low_name);
            }
            let stem = fname.split('.').next().unwrap_or(fname);
            for part in stem.split(['_', '-']) {
                let low = part.to_ascii_lowercase();
                if low.len() >= 3
                    && !matches!(
                        low.as_str(),
                        "test" | "tests" | "src" | "mod" | "lib" | "main" | "check" | "run" | "ops"
                    )
                {
                    keywords.insert(low);
                }
            }
        }
    }
    let mut candidates: Vec<(u32, String)> = Vec::new();
    for sub in ["scripts/ops", "scripts"] {
        let dir = scope.join(sub);
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut ents: Vec<_> = rd.flatten().collect();
        ents.sort_by_key(|e| e.file_name());
        for ent in ents.into_iter().take(32) {
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let fname = ent.file_name().to_string_lossy().into_owned();
            let rel = format!("{sub}/{fname}");
            let path = ent.path();
            if pack::is_secret_rel(&rel) || classify_sensitive_file(&path) {
                continue;
            }
            let low_fname = fname.to_ascii_lowercase();
            let valid_ext = [".py", ".sh", ".bash", ".js", ".mjs"]
                .iter()
                .any(|e| low_fname.ends_with(e));
            if !valid_ext {
                continue;
            }
            let mut score = 0u32;
            let stem = low_fname.split('.').next().unwrap_or(&low_fname);
            for part in stem.split(['_', '-']) {
                if keywords.contains(part) {
                    score = score.saturating_add(4);
                }
            }
            let mut body_low = String::new();
            if let Ok(bytes) = fs::read(&path) {
                let probe = &bytes[..bytes.len().min(8192)];
                if !probe.contains(&0) {
                    body_low = String::from_utf8_lossy(probe).to_ascii_lowercase();
                }
            }
            for bn in &target_basenames {
                if body_low.contains(bn.as_str()) {
                    score = score.saturating_add(6);
                }
            }
            let term_hits = terms
                .iter()
                .filter(|t| t.len() >= 4 && body_low.contains(t.to_ascii_lowercase().as_str()))
                .count() as u32;
            score = score.saturating_add(term_hits.min(4));
            if score >= 4 {
                let runner = if low_fname.ends_with(".py") {
                    format!("python3 {rel}")
                } else if low_fname.ends_with(".bash")
                    || body_low.starts_with("#!/usr/bin/env bash")
                    || body_low.starts_with("#!/bin/bash")
                {
                    format!("bash {rel}")
                } else if low_fname.ends_with(".sh") {
                    format!("sh {rel}")
                } else {
                    format!("node {rel}")
                };
                candidates.push((score, runner));
            }
        }
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    if let Some((best_score, best_cmd)) = candidates.first() {
        let second_score = candidates.get(1).map_or(0, |(s, _)| *s);
        if second_score == 0
            || *best_score >= second_score.saturating_add(3)
            || best_score.saturating_mul(2) >= second_score.saturating_mul(3)
        {
            return Some(best_cmd.clone());
        }
    }
    for (file, cmd) in [("Makefile", "make test"), ("justfile", "just test")] {
        let p = scope.join(file);
        if let Ok(raw) = fs::read_to_string(&p)
            && raw
                .lines()
                .any(|l| l.starts_with("test:") || l.starts_with("test "))
        {
            return Some(cmd.to_owned());
        }
    }
    None
}

fn find_cargo_pkg(scope: &Path, rel: &str) -> Option<String> {
    let mut cur = scope.join(rel).parent()?.to_path_buf();
    loop {
        if let Ok(raw) = fs::read_to_string(cur.join("Cargo.toml")) {
            let mut in_pkg = false;
            for l in raw.lines().map(str::trim) {
                if l.starts_with('[') {
                    in_pkg = l == "[package]";
                } else if in_pkg
                    && let Some(r) = l.strip_prefix("name")
                    && let Some((_, v)) = r.split_once('=')
                {
                    let n = v.trim().trim_matches('"').trim_matches('\'');
                    if !n.is_empty() {
                        return Some(n.to_owned());
                    }
                }
            }
        }
        if cur == scope || !cur.pop() {
            return None;
        }
    }
}

fn synthesize_test_cmd(
    scope: &Path,
    test_paths: &[String],
    def_paths: &[String],
    terms: &[String],
) -> Option<String> {
    let first = test_paths
        .first()
        .or_else(|| def_paths.first())
        .map(String::as_str);
    let pkg = first
        .and_then(|rel| find_cargo_pkg(scope, rel))
        .or_else(|| def_paths.iter().find_map(|rel| find_cargo_pkg(scope, rel)));
    if pkg.is_some() || scope.join("Cargo.toml").is_file() {
        let itest = test_paths.first().and_then(|p| {
            let path = Path::new(p);
            path.components()
                .any(|c| c.as_os_str() == "tests")
                .then(|| path.file_stem()?.to_str().map(str::to_owned))
                .flatten()
        });
        return Some(match (pkg, itest) {
            (Some(p), Some(t)) => format!("cargo test -p {p} --test {t}"),
            (None, Some(t)) => format!("cargo test --test {t}"),
            (Some(p), None) => format!("cargo test -p {p}"),
            (None, None) => "cargo test".into(),
        });
    }
    if scope.join("pyproject.toml").is_file()
        || scope.join("pytest.ini").is_file()
        || scope.join("setup.py").is_file()
        || scope.join("setup.cfg").is_file()
    {
        return Some(
            test_paths
                .first()
                .map_or("pytest -q".into(), |p| format!("pytest -q {p}")),
        );
    }
    if scope.join("go.mod").is_file() {
        return Some("go test ./...".into());
    }
    if scope.join("package.json").is_file() {
        return Some(
            test_paths
                .first()
                .map_or("npm test --silent".into(), |p| format!("npm test -- {p}")),
        );
    }
    if let Some(script_cmd) = discover_verify_script(scope, terms, test_paths, def_paths) {
        return Some(script_cmd);
    }
    None
}

fn is_rust_test_attr(t: &str) -> bool {
    t.starts_with("#[test]")
        || t.starts_with("#[tokio::test")
        || t.starts_with("#[async_std::test")
        || t.starts_with("#[actix_rt::test")
        || t.starts_with("#[rstest")
}

fn starts_with_js_test_call(t: &str) -> bool {
    [
        "describe(",
        "describe.skip(",
        "describe.only(",
        "describe.each(",
        "it(",
        "it.skip(",
        "it.only(",
        "it.each(",
        "it.concurrent(",
        "test(",
        "test.skip(",
        "test.only(",
        "test.each(",
        "test.concurrent(",
        "Deno.test(",
    ]
    .iter()
    .any(|p| t.starts_with(p))
}

fn scan_py_decorator_top(lines: &[String], def_idx: usize) -> usize {
    let mut s = def_idx;
    let min_s = def_idx.saturating_sub(6);
    let mut paren_bal = 0i32;
    let mut cur = def_idx;
    while cur > min_s {
        cur -= 1;
        let t = lines[cur].trim();
        if t.is_empty() || t.starts_with('#') {
            break;
        }
        if paren_bal == 0 {
            if t.starts_with('@') {
                s = cur;
                continue;
            }
            if t.ends_with(')') {
                let d: i32 = t
                    .bytes()
                    .map(|b| match b {
                        b')' | b']' => 1,
                        b'(' | b'[' => -1,
                        _ => 0,
                    })
                    .sum();
                if d > 0 {
                    paren_bal = d;
                    continue;
                }
            }
            break;
        }
        for b in t.bytes() {
            match b {
                b')' | b']' => paren_bal += 1,
                b'(' | b'[' => paren_bal -= 1,
                _ => {}
            }
        }
        if paren_bal <= 0 && t.starts_with('@') {
            paren_bal = 0;
            s = cur;
        } else if paren_bal <= 0 {
            break;
        }
    }
    s
}

fn is_brace_test_header(lines: &[String], idx: usize) -> bool {
    let t = lines[idx].trim_start();
    if t.starts_with("fn test_")
        || t.starts_with("async fn test_")
        || t.starts_with("pub fn test_")
        || t.starts_with("pub async fn test_")
        || t.starts_with("func Test")
        || starts_with_js_test_call(t)
    {
        return true;
    }
    if (t.starts_with("fn ")
        || t.starts_with("async fn ")
        || t.starts_with("pub fn ")
        || t.starts_with("pub async fn "))
        && idx > 0
    {
        for back in 1..=2 {
            if idx < back {
                break;
            }
            let prev = lines[idx - back].trim();
            if is_rust_test_attr(prev) {
                return true;
            }
            if !prev.starts_with("#[") {
                break;
            }
        }
    }
    false
}

fn brace_delta_in_code(line: &str, is_rust: bool) -> (i32, bool) {
    let b = line.as_bytes();
    let (mut i, mut delta, mut saw_open) = (0usize, 0i32, false);
    let mut in_str: Option<u8> = None;
    while i < b.len() {
        if let Some(q) = in_str {
            if b[i] == b'\\' {
                i += 2;
                continue;
            }
            if b[i] == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
            break;
        }
        if is_rust && b[i] == b'\'' {
            if b.get(i + 1) == Some(&b'\\') && b.get(i + 3) == Some(&b'\'') {
                i += 4;
                continue;
            }
            if b.get(i + 2) == Some(&b'\'') {
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        if b[i] == b'"' || (!is_rust && matches!(b[i], b'\'' | b'`')) {
            in_str = Some(b[i]);
            i += 1;
            continue;
        }
        if b[i] == b'{' {
            delta += 1;
            saw_open = true;
        } else if b[i] == b'}' {
            delta -= 1;
        }
        i += 1;
    }
    (delta, saw_open)
}

fn indent_cols(line: &str) -> usize {
    line.bytes()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum()
}

fn slice_enclosing_test_span(lines: &[String], hit_line: u64, rel: &str) -> Option<(u64, u64)> {
    if lines.is_empty() || hit_line == 0 {
        return None;
    }
    let total = lines.len();
    let hit_idx = (hit_line as usize).saturating_sub(1).min(total - 1);
    let is_py = rel.to_ascii_lowercase().ends_with(".py");
    let min_scan = hit_idx.saturating_sub(MAX_TEST_SLICE_LINES);

    let (mut start_idx, mut end_idx) = if is_py {
        let mut hdr = None;
        for i in (min_scan..=hit_idx).rev() {
            let t = lines[i].trim_start();
            if t.starts_with("def test_")
                || t.starts_with("async def test_")
                || t.starts_with("def ")
                || t.starts_with("async def ")
            {
                hdr = Some(i);
                break;
            }
        }
        if let Some(h) = hdr {
            let s = scan_py_decorator_top(lines, h);
            let base_ind = indent_cols(&lines[h]);
            let mut e = h;
            for (j, l) in lines.iter().enumerate().skip(h + 1) {
                if l.trim().is_empty() {
                    continue;
                }
                if indent_cols(l) <= base_ind {
                    break;
                }
                e = j;
                if e.saturating_sub(s) + 1 >= MAX_TEST_SLICE_LINES {
                    break;
                }
            }
            (s, e.max(hit_idx))
        } else {
            (hit_idx.saturating_sub(2), (hit_idx + 3).min(total - 1))
        }
    } else {
        let mut hdr = None;
        for i in (min_scan..=hit_idx).rev() {
            if is_brace_test_header(lines, i) {
                hdr = Some(i);
                break;
            }
        }
        if let Some(h) = hdr {
            let mut s = h;
            let mut back = 0usize;
            while s > 0 && back < 2 && lines[s - 1].trim_start().starts_with("#[") {
                s -= 1;
                back += 1;
            }
            let is_rust = rel.to_ascii_lowercase().ends_with(".rs");
            let (mut depth, mut seen_open, mut e) = (0i32, false, h);
            for (j, l) in lines
                .iter()
                .enumerate()
                .skip(h)
                .take(MAX_TEST_SLICE_LINES + 4)
            {
                let (d, open) = brace_delta_in_code(l, is_rust);
                seen_open |= open;
                depth += d;
                e = j;
                if seen_open && depth <= 0 {
                    break;
                }
            }
            (s, e.max(hit_idx))
        } else {
            (hit_idx.saturating_sub(2), (hit_idx + 3).min(total - 1))
        }
    };

    if end_idx.saturating_sub(start_idx) + 1 > MAX_TEST_SLICE_LINES {
        if hit_idx < start_idx + MAX_TEST_SLICE_LINES {
            end_idx = start_idx + MAX_TEST_SLICE_LINES - 1;
        } else {
            end_idx = (hit_idx + 2).min(end_idx);
            start_idx = end_idx.saturating_sub(MAX_TEST_SLICE_LINES - 1);
        }
    }
    Some((start_idx as u64 + 1, end_idx as u64 + 1))
}

fn build_test_blocks(
    dir: &Path,
    tests: &[BlastRow],
    defs_out: &[DefBlock],
    test_cap: usize,
    budget: usize,
    cache: &mut FileLineCache,
    trunc: &mut bool,
) -> Vec<TestBlock> {
    if budget < 400 || test_cap < 160 || tests.is_empty() {
        return Vec::new();
    }
    let mut by_file: Vec<(String, Vec<u64>)> = Vec::new();
    for row in tests {
        if let Some((_, lines)) = by_file.iter_mut().find(|(p, _)| p == &row.path) {
            if !lines.contains(&row.line) {
                lines.push(row.line);
            }
        } else {
            by_file.push((row.path.clone(), vec![row.line]));
        }
    }
    if by_file.is_empty() || by_file.len() > 3 {
        return Vec::new();
    }
    let mut blocks = Vec::new();
    let mut used = 0usize;
    for (rel, hit_lines) in by_file {
        let Some(raw_lines) = cache.load(dir, &rel).map(<[String]>::to_vec) else {
            continue;
        };
        let mut spans: Vec<(u64, u64)> = hit_lines
            .iter()
            .filter_map(|&ln| slice_enclosing_test_span(&raw_lines, ln, &rel))
            .collect();
        spans.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (lo, hi) in spans {
            if let Some(last) = merged.last_mut()
                && lo <= last.1.saturating_add(1)
                && hi.saturating_sub(last.0) < MAX_TEST_SLICE_LINES as u64
            {
                last.1 = last.1.max(hi);
            } else {
                merged.push((lo, hi));
            }
        }
        let total_lines = raw_lines.len() as u64;
        for (lo, hi) in merged {
            let slice_raw = &raw_lines[(lo as usize).saturating_sub(1)..hi as usize];
            let hash8 = if slice_raw.iter().all(|l| redact_secret_line(l) == *l) {
                crate::patch_check::range_hash(slice_raw)
            } else {
                String::new()
            };
            let hash_tag = if !hash8.is_empty() {
                format!("@{hash8}")
            } else {
                String::new()
            };
            let eof_tag = if total_lines > 0 && lo == 1 && hi >= total_lines {
                " eof"
            } else {
                ""
            };
            let lines_tag = if total_lines > 0 {
                format!(" lines={total_lines}{eof_tag}")
            } else {
                String::new()
            };
            let covered_in_defs = defs_out
                .iter()
                .any(|d| d.path == rel && !d.hash8.is_empty() && d.start <= lo && hi <= d.end);
            let (header, rendered_lines, block_bytes) = if covered_in_defs {
                let h = format!(
                    "{} [L{lo}-L{hi}{hash_tag}{lines_tag}] (in DEFS)\n",
                    safe_rel(&rel, None)
                );
                let b = h.len();
                (h, Vec::new(), b)
            } else {
                let h = format!(
                    "{} [L{lo}-L{hi}{hash_tag}{lines_tag}]:\n",
                    safe_rel(&rel, None)
                );
                let mut ls = Vec::new();
                let mut b = h.len();
                for n in lo..=hi {
                    let raw = &raw_lines[n as usize - 1];
                    let (clean, alt) = sanitize_code_line_preserve_indent(raw);
                    let sig = if alt { '~' } else { ':' };
                    let row = format!("{n}{sig} {clean}\n");
                    b += row.len();
                    ls.push(row);
                }
                (h, ls, b)
            };
            if used + block_bytes > test_cap {
                *trunc = true;
                continue;
            }
            used += block_bytes;
            blocks.push(TestBlock {
                path: rel.clone(),
                start: lo,
                end: hi,
                total_lines,
                hash8,
                header,
                lines: rendered_lines,
            });
        }
    }
    blocks
}

fn collect_config_and_recent(
    dir: &Path,
    terms: &[String],
    no_wait: bool,
    shared: &mut Option<HelperClient>,
) -> (Vec<String>, Vec<String>, usize) {
    let (mut cfg, mut recent, mut red) = (Vec::new(), Vec::new(), 0);
    if let Ok(rd) = fs::read_dir(dir) {
        let mut ents: Vec<_> = rd.flatten().collect();
        ents.sort_by_key(|e| e.file_name());
        for ent in ents {
            let name = ent.file_name().to_string_lossy().into_owned();
            if !name.starts_with('.') {
                continue;
            }
            let p = ent.path();
            if pack::is_secret_rel(&name) || classify_sensitive_file(&p) {
                red += 1;
                if cfg.len() < 4 {
                    cfg.push(format!("{name} [redacted-secret]"));
                }
            } else if name == ".config"
                && p.is_dir()
                && let Ok(crd) = fs::read_dir(&p)
            {
                let mut files: Vec<_> = crd
                    .flatten()
                    .filter(|c| c.file_type().is_ok_and(|t| t.is_file()))
                    .map(|c| c.path())
                    .take(16)
                    .collect();
                files.sort();
                for f in files {
                    let fname = f.file_name().unwrap_or_default().to_string_lossy();
                    let rel = format!(".config/{fname}");
                    if pack::is_secret_rel(&rel) || classify_sensitive_file(&f) {
                        red += 1;
                        continue;
                    }
                    let Some(raw) = fs::read(&f)
                        .ok()
                        .filter(|b| b.len() <= 65_536 && !b[..b.len().min(512)].contains(&0))
                    else {
                        continue;
                    };
                    for (idx, line) in String::from_utf8_lossy(&raw).lines().enumerate() {
                        let low = line.to_ascii_lowercase();
                        if terms.iter().any(|t| low.contains(t.as_str())) && cfg.len() < 6 {
                            let clean =
                                micro_line(&sanitize_line(&redact_secret_line(line)).0, 130);
                            cfg.push(format!("{rel}:{}: {clean}", idx + 1));
                        }
                    }
                }
            }
        }
    }
    if let Some(c) = shared.as_mut() {
        let mut req = json!({
            "op": "recent",
            "scope": dir.to_string_lossy(),
            "since_secs": 900,
            "limit": 6,
            "show_hidden": false,
            "not_path_words": crate::DEFAULT_AGENT_ARTIFACTS,
        });
        let cachedir_globs = crate::multi_scope::cachedir_tag_not_globs(dir);
        if !cachedir_globs.is_empty() {
            req["not_globs"] = cachedir_globs.into();
        }
        if let Ok(r) = c.request_waiting_for_base(req, !no_wait) {
            for h in r["hits"].as_array().into_iter().flatten() {
                if h["kind"].as_str() == Some("dir") {
                    continue;
                }
                if let Some(raw) = h["path"].as_str() {
                    let clean = client::strip_verbatim_prefix(PathBuf::from(raw));
                    if let Ok(rp) = clean.strip_prefix(dir) {
                        let rel = rp.to_string_lossy().replace('\\', "/");
                        if !rel.is_empty()
                            && !pack::is_secret_rel(&rel)
                            && !classify_sensitive_file(&clean)
                            && !recent.contains(&rel)
                        {
                            recent.push(rel);
                        }
                    }
                }
            }
        }
    }
    (cfg, recent, red)
}

fn take_capped(items: &[String], byte_cap: usize, trunc: &mut bool) -> (Vec<String>, usize) {
    let (mut out, mut used) = (Vec::new(), 0usize);
    for it in items {
        if used + it.len() + 1 > byte_cap {
            *trunc = true;
            break;
        }
        used += it.len() + 1;
        out.push(it.clone());
    }
    (out, used)
}

pub(crate) fn run_brief_with_client(
    _prog: &str,
    opts: BriefOpts,
    out: &mut impl Write,
    shared: &mut Option<HelperClient>,
    tried: &mut bool,
) -> Result<i32, String> {
    let started = Instant::now();
    let (terms, explicit_syms) = extract_brief_query(&opts.raw_terms);
    let max_bytes = opts.budget * 4;
    let dir_s = opts.dir.to_string_lossy();
    let base_s = sanitize_line(&dir_s).0;
    let overhead = base_s.len() + 260;
    let body_cap = max_bytes.saturating_sub(overhead);
    let defs_cap = body_cap * 55 / 100;
    let pack_budget = if opts.budget >= 400 {
        (defs_cap / 2).clamp(240, 2_400)
    } else {
        (defs_cap / 4).max(120)
    };
    let pack_opts = PackOpts {
        raw_terms: terms.clone(),
        dir: opts.dir.clone(),
        budget: pack_budget,
        max_files: 8,
        hidden: false,
        json: false,
        agent: true,
        auto_agent: true,
        toon: true,
        no_wait: opts.no_wait,
    };
    let mut line_cache = FileLineCache::default();
    let pack_res = pack::execute_pack(&pack_opts, shared, tried)?;
    let ranked_pack = rank_packed_files(&pack_res.files, &opts.raw_terms);
    let ranked_refs: Vec<&pack::PackedFile> = ranked_pack.iter().map(|(f, _, _)| *f).collect();
    let syms = pick_primary_symbols(&explicit_syms, &terms, &ranked_refs);
    let blast = probe_blast_symbols(
        &syms,
        &opts.dir,
        opts.no_wait,
        shared,
        tried,
        &mut line_cache,
    );
    let has_non_script_def = ranked_pack
        .iter()
        .any(|(f, _, _)| !is_script_or_tooling_rel(&f.path));
    let def_paths: Vec<String> = ranked_pack
        .iter()
        .filter(|(f, _, _)| !has_non_script_def || !is_script_or_tooling_rel(&f.path))
        .map(|(f, _, _)| f.path.clone())
        .collect();
    let test_paths: Vec<String> = blast.tests.iter().map(|r| r.path.clone()).collect();
    let test_cmd = synthesize_test_cmd(&opts.dir, &test_paths, &def_paths, &terms);
    let (cfg_all, recent_all, cfg_red) =
        collect_config_and_recent(&opts.dir, &terms, opts.no_wait, shared);

    let extra_cmd = test_cmd.as_ref().map_or(0, String::len);
    let body_cap = body_cap.saturating_sub(extra_cmd);
    let defs_cap = body_cap * 55 / 100;
    let mut trunc = pack_res.truncated || !blast.exact;
    let (mut defs_out, mut defs_bytes) = (Vec::<DefBlock>::new(), 0usize);
    let (mut backfill_files, mut backfill_extra_lines, mut backfill_extra_bytes) =
        (0usize, 0usize, 0usize);
    for (f, adj_score, _) in ranked_pack.iter().take(5) {
        let safe_p = safe_rel(&f.path, None);
        // Reserve room for ` [L1000-L2000@a1b2c3d4 lines=10000 eof score=100.0]:\n` so budget never overflows.
        let hdr_est = safe_p.len() + 56;
        if defs_bytes + hdr_est + 24 > defs_cap {
            trunc = true;
            break;
        }
        let disk_lines = line_cache.load(&opts.dir, &f.path).map(<[String]>::to_vec);
        let total_lines = disk_lines.as_ref().map_or(0u64, |ls| ls.len() as u64);
        let mut kept = Vec::new();
        let mut kept_nums = Vec::new();
        let mut orig_sigils: HashMap<u64, char> = HashMap::new();
        let mut lines_bytes = 0usize;
        for l in &f.lines {
            if let Some((n, sig, rest)) = split_agent_line(l) {
                orig_sigils.entry(n).or_insert(sig);
                let raw_src = disk_lines
                    .as_deref()
                    .and_then(|ls| ls.get((n as usize).saturating_sub(1)))
                    .map(String::as_str)
                    .unwrap_or(rest);
                let (clean, alt) = sanitize_code_line_preserve_indent(raw_src);
                let row = format!("{n}{} {clean}\n", if alt { '~' } else { sig });
                if defs_bytes + hdr_est + lines_bytes + row.len() > defs_cap {
                    trunc = true;
                    break;
                }
                lines_bytes += row.len();
                kept.push(row);
                kept_nums.push(n);
            }
        }
        if !kept.is_empty()
            && opts.budget >= 400
            && !is_test_rel(&f.path)
            && backfill_files < 3
            && let Some(raw_lines) = disk_lines.as_deref()
            && !raw_lines.is_empty()
        {
            if raw_lines.len() <= 16 && kept_nums.len() < raw_lines.len() {
                let extra_lines = raw_lines.len().saturating_sub(kept_nums.len());
                let mut full_rows = Vec::with_capacity(raw_lines.len());
                let mut full_nums = Vec::with_capacity(raw_lines.len());
                let mut full_bytes = 0usize;
                for (idx, raw) in raw_lines.iter().enumerate() {
                    let n = idx as u64 + 1;
                    let sig = orig_sigils.get(&n).copied().unwrap_or('-');
                    let (clean, alt) = sanitize_code_line_preserve_indent(raw);
                    let row = format!("{n}{} {clean}\n", if alt { '~' } else { sig });
                    full_bytes += row.len();
                    full_rows.push(row);
                    full_nums.push(n);
                }
                let extra_bytes = full_bytes.saturating_sub(lines_bytes);
                if defs_bytes + hdr_est + full_bytes <= defs_cap
                    && backfill_extra_lines + extra_lines <= 48
                    && backfill_extra_bytes + extra_bytes <= 2_400
                {
                    kept = full_rows;
                    kept_nums = full_nums;
                    lines_bytes = full_bytes;
                    backfill_files += 1;
                    backfill_extra_lines += extra_lines;
                    backfill_extra_bytes += extra_bytes;
                }
            } else if raw_lines.len() > 16 && kept_nums[0] > 1 && kept_nums[0] <= 4 {
                let first = kept_nums[0];
                let extra_lines = (first - 1) as usize;
                let mut lead_rows = Vec::new();
                let mut lead_nums = Vec::new();
                let mut lead_bytes = 0usize;
                for n in 1..first {
                    let raw = &raw_lines[n as usize - 1];
                    let (clean, alt) = sanitize_code_line_preserve_indent(raw);
                    let row = format!("{n}{} {clean}\n", if alt { '~' } else { '-' });
                    lead_bytes += row.len();
                    lead_rows.push(row);
                    lead_nums.push(n);
                }
                if defs_bytes + hdr_est + lines_bytes + lead_bytes <= defs_cap
                    && backfill_extra_lines + extra_lines <= 48
                    && backfill_extra_bytes + lead_bytes <= 2_400
                {
                    lead_rows.extend(kept);
                    lead_nums.extend(kept_nums);
                    kept = lead_rows;
                    kept_nums = lead_nums;
                    lines_bytes += lead_bytes;
                    backfill_files += 1;
                    backfill_extra_lines += extra_lines;
                    backfill_extra_bytes += lead_bytes;
                }
            }
        }
        if !kept.is_empty() {
            let start = kept_nums[0];
            let end = *kept_nums.last().unwrap_or(&start);
            let contiguous = kept_nums.windows(2).all(|w| w[1] == w[0] + 1);
            let hash8 = if contiguous {
                line_cache.span_hash(&opts.dir, &f.path, start, end)
            } else {
                String::new()
            };
            let hash_tag = if !hash8.is_empty() {
                format!("@{hash8}")
            } else {
                String::new()
            };
            let eof_tag = if total_lines > 0 && start == 1 && end >= total_lines {
                " eof"
            } else {
                ""
            };
            let lines_tag = if total_lines > 0 {
                format!(" lines={total_lines}{eof_tag}")
            } else {
                String::new()
            };
            let header = format!(
                "{safe_p} [L{start}-L{end}{hash_tag}{lines_tag} score={:.1}]:\n",
                *adj_score
            );
            defs_bytes += header.len() + lines_bytes;
            defs_out.push(DefBlock {
                path: f.path.clone(),
                score: *adj_score,
                start,
                end,
                total_lines,
                hash8,
                header,
                lines: kept,
            });
        }
    }
    let blast_cap = body_cap * 25 / 100;
    let include_blast_hash = blast.total_callers <= 12 && blast.callers.len() <= 12;
    let impl_strs: Vec<String> = blast
        .impls
        .iter()
        .map(|r| r.render(include_blast_hash))
        .collect();
    let caller_strs: Vec<String> = blast
        .callers
        .iter()
        .map(|r| r.render(include_blast_hash))
        .collect();
    let impl_cap = if caller_strs.is_empty() {
        blast_cap
    } else {
        blast_cap * 45 / 100
    };
    let (impls, impl_used) = take_capped(&impl_strs, impl_cap, &mut trunc);
    let (callers, _) = take_capped(
        &caller_strs,
        blast_cap.saturating_sub(impl_used),
        &mut trunc,
    );
    let cfg_cap = body_cap * 8 / 100;
    let cfg_split = if recent_all.is_empty() {
        cfg_cap
    } else {
        cfg_cap * 65 / 100
    };
    let (cfg_rows, cfg_used) = take_capped(&cfg_all, cfg_split, &mut trunc);
    let (recent_rows, recent_used) =
        take_capped(&recent_all, cfg_cap.saturating_sub(cfg_used), &mut trunc);
    let cfg_slack = cfg_cap
        .saturating_sub(cfg_used + recent_used)
        .min(body_cap * 6 / 100);
    let test_cap = body_cap * 12 / 100 + cfg_slack;
    let include_test_hash = blast.tests.len() <= 12;
    let test_all: Vec<String> = blast
        .tests
        .iter()
        .map(|r| r.render(include_test_hash))
        .collect();
    let test_blocks = build_test_blocks(
        &opts.dir,
        &blast.tests,
        &defs_out,
        test_cap,
        opts.budget,
        &mut line_cache,
        &mut trunc,
    );
    let (test_rows, _) = if test_blocks.is_empty() {
        take_capped(&test_all, test_cap, &mut trunc)
    } else {
        (test_all, 0)
    };
    let redacted = pack_res.redacted_secrets + blast.redacted + cfg_red;

    let mut body = String::with_capacity(max_bytes);
    if !defs_out.is_empty() {
        body.push_str("## DEFS (55%):\n");
        for d in &defs_out {
            body.push_str(&d.header);
            for r in &d.lines {
                body.push_str(r);
            }
        }
    }
    if !impls.is_empty() || !callers.is_empty() {
        body.push_str(&format!("## BLAST (25%) syms={}:\n", syms.join(",")));
        if !impls.is_empty() {
            body.push_str("# IMPL:\n");
            for r in &impls {
                body.push_str(&format!("{r}\n"));
            }
        }
        if !callers.is_empty() {
            body.push_str("# IN:\n");
            for r in &callers {
                body.push_str(&format!("{r}\n"));
            }
        }
    }
    if !test_blocks.is_empty() || !test_rows.is_empty() || test_cmd.is_some() {
        match &test_cmd {
            Some(c) => body.push_str(&format!("## TESTS (12%) cmd={:?}:\n", sanitize_line(c).0)),
            None => body.push_str("## TESTS (12%):\n"),
        }
        if !test_blocks.is_empty() {
            for tb in &test_blocks {
                body.push_str(&tb.header);
                for r in &tb.lines {
                    body.push_str(r);
                }
            }
        } else {
            for r in &test_rows {
                body.push_str(&format!("{r}\n"));
            }
        }
    }
    if !cfg_rows.is_empty() || !recent_rows.is_empty() {
        body.push_str("## CONFIG_AND_RECENT (8%):\n");
        for r in &cfg_rows {
            body.push_str(&format!("{r}\n"));
        }
        if !recent_rows.is_empty() {
            body.push_str(&format!("recent(15m): {}\n", recent_rows.join(", ")));
        }
    }
    let footer = "# end\n";
    let (blast_cnt, cfg_cnt, tests_cnt) = (
        impls.len() + callers.len(),
        cfg_rows.len() + recent_rows.len(),
        if test_blocks.is_empty() {
            test_rows.len()
        } else {
            test_blocks.len()
        },
    );
    let red_s = if redacted > 0 {
        format!(" redacted={redacted}")
    } else {
        String::new()
    };
    let fin_s = if trunc { " trunc=1" } else { " complete=1" };
    let mut est_tok = (body.len() + footer.len() + base_s.len() + 92).div_ceil(4);
    let hdr = format!(
        "# brief budget={est_tok}/{} defs={} blast={blast_cnt} tests={tests_cnt} cfg={cfg_cnt} src={}{red_s}{fin_s} base={base_s}\n",
        opts.budget,
        defs_out.len(),
        pack_res.source,
    );
    est_tok = (hdr.len() + body.len() + footer.len()).div_ceil(4);
    let took_us = started.elapsed().as_micros() as u64;

    if opts.json || !opts.toon {
        let defs_j: Vec<Value> = defs_out
            .iter()
            .map(|d| {
                let mut obj = json!({
                    "path": d.path,
                    "score": d.score,
                    "start": d.start,
                    "end": d.end,
                    "lines": d.lines,
                });
                if !d.hash8.is_empty() {
                    obj["hash"] = d.hash8.clone().into();
                }
                if d.total_lines > 0 {
                    obj["total_lines"] = d.total_lines.into();
                    obj["eof"] = (d.start == 1 && d.end >= d.total_lines).into();
                }
                obj
            })
            .collect();
        let test_blocks_j: Vec<Value> = test_blocks
            .iter()
            .map(|tb| {
                let mut obj = json!({
                    "path": tb.path,
                    "start": tb.start,
                    "end": tb.end,
                    "hash": tb.hash8,
                    "lines": tb.lines,
                });
                if tb.total_lines > 0 {
                    obj["total_lines"] = tb.total_lines.into();
                    obj["eof"] = (tb.start == 1 && tb.end >= tb.total_lines).into();
                }
                obj
            })
            .collect();
        let mut payload = json!({
            "base": opts.dir.to_string_lossy(),
            "terms": terms,
            "symbols": syms,
            "source": pack_res.source,
            "budget_tokens": opts.budget,
            "est_tokens": est_tok,
            "took_us": took_us,
            "truncated": trunc,
            "redacted_secrets": redacted,
            "defs": defs_j,
            "blast": {"impls": impls, "callers": callers},
            "tests": test_rows,
            "test_cmd": test_cmd,
            "config": cfg_rows,
            "recent": recent_rows,
        });
        if !test_blocks_j.is_empty() {
            payload["test_blocks"] = test_blocks_j.into();
        }
        serde_json::to_writer(&mut *out, &payload).map_err(|e| e.to_string())?;
        out.write_all(b"\n").map_err(|e| e.to_string())?;
    } else {
        let final_hdr = format!(
            "# brief budget={est_tok}/{} defs={} blast={blast_cnt} tests={tests_cnt} cfg={cfg_cnt} src={}{red_s}{fin_s} base={base_s}\n",
            opts.budget,
            defs_out.len(),
            pack_res.source,
        );
        out.write_all(final_hdr.as_bytes())
            .map_err(|e| e.to_string())?;
        out.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
        out.write_all(footer.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(0)
}
