//! Zero-embedding live-trigram IDF + AST context packer (`hyp pack`, `EXP-W19-R2`).
//!
//! Splits `2..=8` natural-language or identifier terms (expanding camelCase/snake_case), probes
//! `.hdtri` + filename RAM index over one `HelperClient` socket, ranks indexed files by exact
//! IDF-weighted BM25-lite multi-term intersection, demotes imports/tests/decoys, redacts
//! `.env*`/secret files via `tier0`, and packs brace-balanced `xray_context` AST blocks around
//! co-occurrence hotspots within `--budget` tokens.

use crate::client::{self, HelperClient};
use crate::grep::{AGENT_LINE_CHARS, GrepOpts, Output, ScopeOutcome, helper_scope, micro_line};
use crate::tier0::{self, is_secret_file};
use crate::toon_sigil::{safe_rel, sanitize_line, split_agent_line};
use crate::xray_context::add_xray_context;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

pub const DEFAULT_BUDGET: usize = 1_200;
const MIN_BUDGET: usize = 120;
const MAX_BUDGET: usize = 8_000;
const DEFAULT_MAX_FILES: usize = 5;
const MAX_TERMS: usize = 8;
const PROBE_MAX_FILES: u64 = 120;
const REFINE_TOP_K: usize = 14;
const STOPWORDS: &str = "the and for with from that this into over when where what how why fix add \
    bug error issue code file files make does not are was can all use using need find check show \
    get set new has have should would could about after before under between function method \
    struct class impl trait return value";

pub const PACK_HELP: &str = "\
{PROG} pack - zero-embedding live-trigram IDF + AST context packer

USAGE:
  {PROG} pack [FLAGS] <TASK_WORDS...> [DIR]

FLAGS:
  -b, --budget <TOK>     token budget (default 1200, range 120..=8000)
  -n, --max-files <N>    max files to pack (default 5, range 1..=8)
  -d, --dir <DIR>        directory scope (trailing DIR also works)
  -., -H, --hidden       include non-secret dotfiles (.env* always redacted)
  -j, --json             structured JSON output
  -a, --agent            agent mode (TOON by default; JSON if HYP_AGENT_FORMAT=json)
      --no-wait          do not wait for the first index build
  -h, --help             this help";

pub fn pack_help_text(prog: &str) -> String {
    PACK_HELP.replace("{PROG}", prog)
}

pub fn print_pack_help(prog: &str) {
    println!("{}", pack_help_text(prog));
}

#[derive(Debug, Clone)]
pub struct PackOpts {
    pub raw_terms: Vec<String>,
    pub dir: PathBuf,
    pub budget: usize,
    pub max_files: usize,
    pub hidden: bool,
    pub json: bool,
    pub agent: bool,
    pub auto_agent: bool,
    pub toon: bool,
    pub no_wait: bool,
}

#[derive(Debug, Clone)]
pub struct PackedFile {
    pub path: String,
    pub score: f64,
    pub matched_terms: Vec<String>,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PackResult {
    pub base: PathBuf,
    pub terms: Vec<String>,
    pub source: &'static str,
    pub indexed_files: u64,
    pub candidates: usize,
    pub redacted_secrets: usize,
    pub budget_tokens: usize,
    pub est_tokens: usize,
    pub took_us: u64,
    pub truncated: bool,
    pub files: Vec<PackedFile>,
}

pub fn parse_pack_args(args: &[String]) -> Result<Option<PackOpts>, String> {
    parse_pack_args_at(args, Path::new("."))
}

pub fn parse_pack_args_at(args: &[String], cwd: &Path) -> Result<Option<PackOpts>, String> {
    let mut budget = DEFAULT_BUDGET;
    let mut max_files = DEFAULT_MAX_FILES;
    let mut hidden = false;
    let mut json = false;
    let mut agent = false;
    let mut no_wait = false;
    let mut explicit_dir: Option<String> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut after_ddash = false;
    let mut i = 0;

    while i < args.len() {
        let a = args[i].as_str();
        if after_ddash {
            pos.push(args[i].clone());
            i += 1;
            continue;
        }
        let next = |idx: &mut usize, f: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {f}"))
        };
        match a {
            "--" => after_ddash = true,
            "-h" | "--help" => return Ok(None),
            "-j" | "--json" => json = true,
            "-a" | "--agent" => agent = true,
            "-." | "-H" | "--hidden" => hidden = true,
            "--no-wait" => no_wait = true,
            "-b" | "--budget" => {
                budget = parse_usize(&next(&mut i, a)?, a)?.clamp(MIN_BUDGET, MAX_BUDGET);
            }
            s if s.starts_with("--budget=") => {
                budget = parse_usize(&s[9..], "--budget")?.clamp(MIN_BUDGET, MAX_BUDGET);
            }
            "-n" | "--max-files" => {
                max_files = parse_usize(&next(&mut i, a)?, a)?.clamp(1, 8);
            }
            s if s.starts_with("--max-files=") => {
                max_files = parse_usize(&s[12..], "--max-files")?.clamp(1, 8);
            }
            "-d" | "--dir" | "--scope" => explicit_dir = Some(next(&mut i, a)?),
            s if s.starts_with('-') && s.len() > 1 => {
                if let Some(rest) = s.strip_prefix("-b") {
                    budget = parse_usize(rest, "-b")?.clamp(MIN_BUDGET, MAX_BUDGET);
                } else if let Some(rest) = s.strip_prefix("-n") {
                    max_files = parse_usize(rest, "-n")?.clamp(1, 8);
                } else {
                    return Err(format!("unknown pack flag: {s}"));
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
    if pos.is_empty() || extract_terms(&pos).is_empty() {
        return Err("missing TASK_WORDS (see 'pack --help')".into());
    }
    let dir = crate::canonical_dir_at(cwd, explicit_dir.as_deref().unwrap_or("."))?;
    Ok(Some(PackOpts {
        raw_terms: pos,
        dir,
        budget,
        max_files,
        hidden,
        json,
        agent,
        auto_agent: false,
        toon: true,
        no_wait,
    }))
}

fn parse_usize(raw: &str, flag: &str) -> Result<usize, String> {
    raw.parse::<usize>()
        .map_err(|_| format!("invalid {flag} value: '{raw}'"))
}

/// Splits natural-language and camelCase/snake_case query words into `1..=8` lowercase stems.
pub fn extract_terms(raw_words: &[String]) -> Vec<String> {
    let mut all = Vec::new();
    for raw in raw_words {
        for chunk in raw.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            for seg in chunk.split('_').filter(|s| !s.is_empty()) {
                split_camel(seg, &mut all);
            }
        }
    }
    let stem = |w: &str| -> String {
        let low = w.to_ascii_lowercase();
        if low.len() >= 5
            && low.ends_with('s')
            && !["ss", "us", "is", "as", "ies"]
                .iter()
                .any(|suf| low.ends_with(suf))
        {
            low[..low.len() - 1].to_owned()
        } else {
            low
        }
    };
    let collect = |drop_stop: bool, min_len: usize| -> Vec<String> {
        let mut out = Vec::new();
        for w in &all {
            let s = stem(w);
            if s.len() < min_len || (drop_stop && STOPWORDS.split(' ').any(|sw| sw == s)) {
                continue;
            }
            if !out.contains(&s) {
                out.push(s);
            }
        }
        out
    };
    let mut terms = collect(true, 3);
    if terms.is_empty() {
        terms = collect(false, 2);
    }
    if terms.len() > MAX_TERMS {
        let mut idx: Vec<usize> = (0..terms.len()).collect();
        idx.sort_by(|&a, &b| terms[b].len().cmp(&terms[a].len()).then_with(|| a.cmp(&b)));
        idx.truncate(MAX_TERMS);
        idx.sort_unstable();
        terms = idx.into_iter().map(|i| terms[i].clone()).collect();
    }
    terms
}

fn split_camel(s: &str, out: &mut Vec<String>) {
    let b = s.as_bytes();
    let mut start = 0;
    for i in 1..b.len() {
        let boundary = ((b[i - 1].is_ascii_lowercase() || b[i - 1].is_ascii_digit())
            && b[i].is_ascii_uppercase())
            || (b[i - 1].is_ascii_uppercase()
                && b[i].is_ascii_uppercase()
                && b.get(i + 1).is_some_and(u8::is_ascii_lowercase));
        if boundary {
            out.push(s[start..i].to_owned());
            start = i;
        }
    }
    if start < b.len() {
        out.push(s[start..].to_owned());
    }
}

/// True when any path component is a credential file or secret dot folder (`.env*`, `.ssh`, ...).
pub fn is_secret_rel(rel: &str) -> bool {
    Path::new(rel).components().any(|c| match c {
        Component::Normal(n) => {
            let s = n.to_string_lossy();
            let low = s.to_ascii_lowercase();
            is_secret_file(&s)
                || matches!(
                    low.as_str(),
                    ".ssh" | ".gnupg" | ".aws" | ".kube" | ".vault"
                )
        }
        _ => false,
    })
}

fn rel_under(path: &Path, scope: &Path) -> Option<String> {
    let clean = client::strip_verbatim_prefix(path.to_path_buf());
    let rel = clean.strip_prefix(scope).ok()?;
    let joined = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    (!joined.is_empty()).then_some(joined)
}

fn path_prior(rel: &str) -> f64 {
    let low = rel.to_ascii_lowercase();
    if [
        "target/",
        "node_modules/",
        "dist/",
        "vendor/",
        ".min.",
        ".map",
    ]
    .iter()
    .any(|k| low.contains(k))
    {
        return 0.15;
    }
    if [
        "tests/",
        "test/",
        "benches/",
        "fixtures/",
        "__tests__/",
        "examples/",
        "_test.",
        ".test.",
        ".spec.",
    ]
    .iter()
    .any(|k| low.contains(k))
    {
        return 0.45;
    }
    if [".md", ".txt", ".json", ".lock", "changelog", "docs/"]
        .iter()
        .any(|k| low.contains(k))
    {
        return 0.50;
    }
    let code = [
        ".rs", ".ts", ".tsx", ".js", ".py", ".go", ".c", ".cpp", ".h", ".java", ".kt", ".zig",
        ".swift",
    ]
    .iter()
    .any(|e| low.ends_with(e));
    if code { 1.15 } else { 0.85 }
}

/// Returns `(weight, is_noise_import_or_comment, is_declaration)`.
fn line_role(raw: &str) -> (f64, bool, bool) {
    let t = raw.trim_start();
    if [
        "use ",
        "pub use ",
        "import ",
        "from ",
        "#include ",
        "extern crate ",
    ]
    .iter()
    .any(|p| t.starts_with(p))
    {
        return (0.12, true, false);
    }
    if ["//", "/*", "*", "# "].iter().any(|p| t.starts_with(p)) || t == "#" {
        return (0.35, true, false);
    }
    let mut s = t;
    for prefix in [
        "pub(crate) ",
        "pub(super) ",
        "pub ",
        "export default ",
        "export ",
        "async ",
        "unsafe ",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
        }
    }
    let decl = [
        "fn ",
        "struct ",
        "enum ",
        "trait ",
        "impl ",
        "impl<",
        "type ",
        "const ",
        "static ",
        "def ",
        "class ",
        "func ",
        "function ",
        "interface ",
    ]
    .iter()
    .any(|p| s.starts_with(p));
    (if decl { 1.6 } else { 1.0 }, false, decl)
}

#[derive(Default)]
struct Cand {
    tf: [u32; MAX_TERMS],
    path_mask: u8,
    score: f64,
    anchors: Vec<usize>,
    import_only: bool,
}

fn probe_grep_opts(term: &str, opts: &PackOpts) -> GrepOpts {
    GrepOpts {
        pattern: Some(term.to_owned()),
        mode: "literal",
        case: "insensitive",
        output: Output::Count,
        agent: true,
        hidden: opts.hidden,
        limit: Some(PROBE_MAX_FILES),
        token_budget: Some(8_000),
        no_wait: opts.no_wait,
        ..GrepOpts::default()
    }
}

/// Exact IDF-weighted BM25-lite score with multi-term intersection boost and path prior.
pub fn bm25_score(tf: &[u32; MAX_TERMS], path_mask: u8, idf: &[f64], prior: f64) -> f64 {
    let mut score = 0.0;
    let mut distinct = 0usize;
    for (i, &w) in idf.iter().enumerate() {
        let hit_c = tf[i] > 0;
        let hit_p = (path_mask & (1 << i)) != 0;
        if hit_c {
            let f = tf[i] as f64;
            score += w * (f * 2.2) / (f + 1.2);
        }
        if hit_p {
            score += w * 1.4;
        }
        if hit_c || hit_p {
            distinct += 1;
        }
    }
    score * (1.0 + 0.45 * distinct.saturating_sub(1) as f64) * prior
}

pub(crate) fn execute_pack(
    opts: &PackOpts,
    client: &mut Option<HelperClient>,
    tried_connect: &mut bool,
) -> Result<PackResult, String> {
    let started = Instant::now();
    let terms = extract_terms(&opts.raw_terms);
    let force_t0 = std::env::var_os("HYPERDRIVE_TIER0").is_some_and(|v| v == "1");
    if !force_t0 && client.is_none() && !*tried_connect {
        *tried_connect = true;
        if let Ok(c) = HelperClient::connect_or_spawn() {
            *client = Some(c);
        }
    }
    let mut use_tier0 = force_t0 || client.is_none();
    let scope_s = opts.dir.to_string_lossy().into_owned();
    let mut cands: HashMap<String, Cand> = HashMap::new();
    let mut redacted_set: HashSet<String> = HashSet::new();
    let mut dfs = vec![0u64; terms.len()];
    let mut corpus_n = 1u64;

    for (ti, term) in terms.iter().enumerate() {
        let g = probe_grep_opts(term, opts);
        let reply = if !use_tier0 && let Some(c) = client.as_mut() {
            match helper_scope(c, &g, &opts.dir)? {
                ScopeOutcome::Reply(r) => r,
                ScopeOutcome::Tier0(_) => {
                    use_tier0 = true;
                    tier0::search(&g, &opts.dir)?
                }
            }
        } else {
            tier0::search(&g, &opts.dir)?
        };
        let acct = &reply[crate::epistemic_cert::INTERNAL_ACCT_KEY];
        let scanned = acct["scanned"]
            .as_u64()
            .or_else(|| reply["scanned"].as_u64())
            .unwrap_or(0);
        let c_cnt = acct["candidates"].as_u64().unwrap_or(scanned);
        let pruned = acct["trigram_pruned"].as_u64().unwrap_or(0);
        corpus_n = corpus_n.max(c_cnt.max(scanned).saturating_add(pruned));
        let base = reply["b"]
            .as_str()
            .map(PathBuf::from)
            .unwrap_or_else(|| opts.dir.clone());
        let rows = reply["f"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        let raw_df = reply["total_matching_files"]
            .as_u64()
            .unwrap_or(rows.len() as u64);
        dfs[ti] = if reply["trunc"] == true {
            raw_df.max(c_cnt)
        } else {
            raw_df
        };
        for row in rows {
            let Some(parts) = row.as_array() else {
                continue;
            };
            let Some(rel_raw) = parts.first().and_then(Value::as_str) else {
                continue;
            };
            let Some(rel) = rel_under(&base.join(rel_raw), &opts.dir) else {
                continue;
            };
            if is_secret_rel(&rel) {
                redacted_set.insert(rel);
                continue;
            }
            let cnt = parts
                .get(1)
                .and_then(Value::as_u64)
                .unwrap_or(1)
                .min(u32::MAX as u64) as u32;
            cands.entry(rel).or_default().tf[ti] = cnt;
        }
        if !use_tier0 && let Some(c) = client.as_mut() {
            let req = json!({
                "op": "find",
                "q": term,
                "scope": scope_s,
                "limit": 24,
                "kind": "file",
                "words_in_path": true,
                "finder_hidden": false,
                "show_hidden": opts.hidden,
                "not_path_words": ["target", "dist", ".venv", "__pycache__", "node_modules", "build", "vendor"]
            });
            if let Ok(fr) = c.request_waiting_for_base(req, !opts.no_wait)
                && let Some(hits) = fr["hits"].as_array()
            {
                for h in hits {
                    if let Some(p) = h["path"].as_str()
                        && let Some(rel) = rel_under(Path::new(p), &opts.dir)
                    {
                        if is_secret_rel(&rel) {
                            redacted_set.insert(rel);
                            continue;
                        }
                        cands.entry(rel).or_default().path_mask |= 1 << ti;
                    }
                }
            }
        }
    }

    corpus_n = corpus_n.max(cands.len() as u64).max(1);
    let idf: Vec<f64> = dfs
        .iter()
        .map(|&d| ((corpus_n as f64 + 1.0) / (d as f64 + 0.5)).ln() + 1.0)
        .collect();
    let total_candidates = cands.len();
    let mut ranked: Vec<(String, Cand)> = cands
        .into_iter()
        .map(|(rel, mut c)| {
            let low = rel.to_ascii_lowercase();
            for (ti, t) in terms.iter().enumerate() {
                if low.contains(t.as_str()) {
                    c.path_mask |= 1 << ti;
                }
            }
            c.score = bm25_score(&c.tf, c.path_mask, &idf, path_prior(&rel));
            (rel, c)
        })
        .collect();
    ranked.sort_by(|a, b| b.1.score.total_cmp(&a.1.score).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(REFINE_TOP_K);
    for (rel, cand) in &mut ranked {
        refine_candidate(&opts.dir, rel, cand, &terms, &idf);
    }
    ranked.sort_by(|a, b| b.1.score.total_cmp(&a.1.score).then_with(|| a.0.cmp(&b.0)));

    let base_hdr =
        96 + scope_s.len() + terms.iter().map(|t| t.len() + 1).sum::<usize>() + "# end\n".len();
    let bytes_cap = opts.budget * 4;
    let mut used_bytes = base_hdr;
    let mut files = Vec::new();
    let mut budget_hit = false;

    let has_real = ranked.iter().any(|(_, c)| !c.import_only && c.score > 0.0);
    for (rel, cand) in ranked
        .into_iter()
        .filter(|(_, c)| !has_real || !c.import_only)
        .take(opts.max_files)
    {
        if cand.score <= 0.0 || is_secret_rel(&rel) {
            continue;
        }
        let mut lines = pack_ast_lines(&opts.dir, &rel, &cand.anchors);
        let matched: Vec<String> = terms
            .iter()
            .enumerate()
            .filter(|(i, _)| cand.tf[*i] > 0 || (cand.path_mask & (1 << i)) != 0)
            .map(|(_, t)| t.clone())
            .collect();
        let hdr_len = safe_rel(&rel, None).len() + 28;
        let body_len: usize = lines.iter().map(|l| l.len() + 2).sum();
        if used_bytes + hdr_len + body_len > bytes_cap {
            if !files.is_empty() && used_bytes + hdr_len + 64 >= bytes_cap {
                budget_hit = true;
                break;
            }
            let keep = bytes_cap.saturating_sub(used_bytes + hdr_len);
            trim_lines_to_budget(&mut lines, keep);
            budget_hit = true;
            used_bytes = bytes_cap;
        } else {
            used_bytes += hdr_len + body_len;
        }
        files.push(PackedFile {
            path: rel,
            score: (cand.score * 10.0).round() / 10.0,
            matched_terms: matched,
            lines,
        });
        if budget_hit {
            break;
        }
    }

    let mut result = PackResult {
        base: opts.dir.clone(),
        terms,
        source: if use_tier0 { "tier0" } else { "helper" },
        indexed_files: corpus_n,
        candidates: total_candidates,
        redacted_secrets: redacted_set.len(),
        budget_tokens: opts.budget,
        est_tokens: 0,
        took_us: started.elapsed().as_micros() as u64,
        truncated: budget_hit,
        files,
    };
    result.est_tokens = render_toon(&result).len().div_ceil(4);
    Ok(result)
}

fn refine_candidate(base: &Path, rel: &str, cand: &mut Cand, terms: &[String], idf: &[f64]) {
    let path = base.join(rel);
    let Ok(meta) = fs::metadata(&path) else {
        return;
    };
    if !meta.is_file() || meta.len() > 4 * 1024 * 1024 {
        return;
    }
    let Ok(raw) = fs::read(&path) else {
        return;
    };
    if raw[..raw.len().min(8_192)].contains(&0) {
        return;
    }
    let text = String::from_utf8_lossy(&raw);
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return;
    }
    let mut tf = [0u32; MAX_TERMS];
    let mut masks = vec![0u8; lines.len()];
    let mut roles = vec![(1.0, false, false); lines.len()];
    let mut real_hits = 0usize;
    let mut any_hits = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        let low = line.to_ascii_lowercase();
        let mut mask = 0u8;
        for (ti, t) in terms.iter().enumerate() {
            if low.contains(t.as_str()) {
                mask |= 1 << ti;
                tf[ti] = tf[ti].saturating_add(1);
            }
        }
        masks[idx] = mask;
        if mask != 0 {
            let role = line_role(line);
            roles[idx] = role;
            any_hits += 1;
            if !role.1 {
                real_hits += 1;
            }
        }
    }
    if any_hits > 0 {
        cand.tf = tf;
    }
    let mut scored_lines: Vec<(usize, f64)> = Vec::new();
    let mut best_win_terms = 0u32;
    for idx in 0..lines.len() {
        if masks[idx] == 0 || (real_hits > 0 && roles[idx].1) {
            continue;
        }
        let lo = idx.saturating_sub(4);
        let hi = (idx + 4).min(lines.len() - 1);
        let win_mask = masks[lo..=hi].iter().fold(0u8, |acc, &m| acc | m);
        let win_idf: f64 = idf
            .iter()
            .enumerate()
            .filter(|(i, _)| (win_mask & (1 << i)) != 0)
            .map(|(_, &w)| w)
            .sum();
        let line_idf: f64 = idf
            .iter()
            .enumerate()
            .filter(|(i, _)| (masks[idx] & (1 << i)) != 0)
            .map(|(_, &w)| w)
            .sum();
        best_win_terms = best_win_terms.max(win_mask.count_ones());
        scored_lines.push((idx, win_idf + line_idf * roles[idx].0));
    }
    scored_lines.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut anchors: Vec<usize> = Vec::new();
    for (idx, _) in scored_lines {
        let promoted = promote_to_decl(&lines, idx, roles[idx].2);
        if anchors.iter().all(|&p| p.abs_diff(promoted) >= 5) {
            anchors.push(promoted);
            if anchors.len() >= 2 {
                break;
            }
        }
    }
    if anchors.is_empty() {
        let fallback = lines
            .iter()
            .take(40)
            .position(|l| line_role(l).2)
            .unwrap_or(0);
        anchors.push(fallback);
    }
    anchors.sort_unstable();
    cand.anchors = anchors;
    cand.import_only = any_hits > 0 && real_hits == 0;
    let import_factor = if cand.import_only { 0.15 } else { 1.0 };
    let cooc = 1.0 + 0.35 * best_win_terms.saturating_sub(1) as f64;
    cand.score = bm25_score(&cand.tf, cand.path_mask, idf, path_prior(rel)) * import_factor * cooc;
}

fn promote_to_decl(lines: &[&str], idx: usize, already_decl: bool) -> usize {
    if already_decl {
        return idx;
    }
    for back in 1..=6.min(idx) {
        let j = idx - back;
        if lines[j].starts_with('}') {
            break;
        }
        if line_role(lines[j]).2 {
            return j;
        }
    }
    idx
}

fn pack_ast_lines(base: &Path, rel: &str, anchors: &[usize]) -> Vec<String> {
    if anchors.is_empty() {
        return Vec::new();
    }
    let Ok(raw) = fs::read(base.join(rel)) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&raw);
    let lines: Vec<&str> = text.lines().collect();
    let cap = AGENT_LINE_CHARS as usize;
    let seeds: Vec<Value> = anchors
        .iter()
        .filter_map(|&idx| {
            lines
                .get(idx)
                .map(|l| Value::from(format!("{}:{}", idx + 1, micro_line(l, cap))))
        })
        .collect();
    if seeds.is_empty() {
        return Vec::new();
    }
    let mut reply = json!({
        "b": base.to_string_lossy(),
        "m": seeds.len() as u64,
        "f": [[rel, seeds.len() as u64, seeds]],
    });
    add_xray_context(&mut reply, cap);
    reply["f"][0][2]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn trim_lines_to_budget(lines: &mut Vec<String>, cap: usize) {
    let total = |ls: &[String]| ls.iter().map(|l| l.len() + 2).sum::<usize>();
    while total(lines) > cap && lines.len() > 1 {
        if let Some(pos) = lines
            .iter()
            .rposition(|l| split_agent_line(l).is_some_and(|(_, s, _)| s == '-'))
        {
            lines.remove(pos);
        } else {
            lines.pop();
        }
    }
}

pub fn render_toon(res: &PackResult) -> String {
    let mut out = format!(
        "# pack terms={} files={}/{} base={} budget={} tok={} src={}",
        res.terms.join(","),
        res.files.len(),
        res.candidates,
        sanitize_line(&res.base.to_string_lossy()).0,
        res.budget_tokens,
        res.est_tokens,
        res.source,
    );
    if res.redacted_secrets > 0 {
        out.push_str(&format!(" redacted={}", res.redacted_secrets));
    }
    if res.truncated {
        out.push_str(" trunc=1");
    }
    out.push('\n');
    for f in &res.files {
        out.push_str(&format!(
            "{} [score={:.1} terms={}/{}]:\n",
            safe_rel(&f.path, None),
            f.score,
            f.matched_terms.len(),
            res.terms.len()
        ));
        for line in &f.lines {
            if let Some((n, sigil, rest)) = split_agent_line(line) {
                let (clean, altered) = sanitize_line(rest);
                let out_sigil = if altered { '~' } else { sigil };
                out.push_str(&format!("{n}{out_sigil} {clean}\n"));
            } else {
                out.push_str(&format!("{}\n", sanitize_line(line).0));
            }
        }
    }
    out.push_str("# end\n");
    out
}

pub fn render_json(res: &PackResult) -> Value {
    let files: Vec<Value> = res
        .files
        .iter()
        .map(|f| {
            json!({
                "path": f.path,
                "score": f.score,
                "matched_terms": f.matched_terms,
                "lines": f.lines,
            })
        })
        .collect();
    json!({
        "base": res.base.to_string_lossy(),
        "terms": res.terms,
        "source": res.source,
        "indexed_files": res.indexed_files,
        "candidates": res.candidates,
        "redacted_secrets": res.redacted_secrets,
        "budget_tokens": res.budget_tokens,
        "est_tokens": res.est_tokens,
        "took_us": res.took_us,
        "truncated": res.truncated,
        "files": files,
    })
}

pub(crate) fn run_pack_with_client(
    opts: PackOpts,
    out: &mut impl Write,
    shared_client: &mut Option<HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    let res = execute_pack(&opts, shared_client, tried_connect)?;
    if opts.json || !opts.toon {
        serde_json::to_writer(&mut *out, &render_json(&res)).map_err(|e| e.to_string())?;
        out.write_all(b"\n").map_err(|e| e.to_string())?;
    } else {
        out.write_all(render_toon(&res).as_bytes())
            .map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(0)
}
