//! `EXP-W21-5`: Working-tree AST signature-vs-body diff & unupdated-caller certificate
//! (`hyp impact [--staged | <REV>]`, alias `hyp diff-blast`).

use crate::blast;
use crate::client::{self, HelperClient};
use crate::slice::{classify_sensitive_file, redact_secret_line, sanitize_code_line};
use crate::xray_context::{Lang, find_enclosing_header};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

const DEFAULT_BUDGET_TOKENS: usize = 600;
const MAX_SIG_PROBES: usize = 8;
const MAX_FILE_READ: usize = 2 * 1024 * 1024;
const RECENT_WINDOW_SECS: u64 = 900;
const MAX_IMPACT_CALLER_CONTEXT_LINES: usize = 16;

#[derive(Debug, Clone)]
pub struct ImpactOpts {
    pub scope: PathBuf,
    pub staged: bool,
    pub rev: Option<String>,
    pub exts: Vec<String>,
    pub budget_tokens: usize,
    pub json: bool,
    pub agent: bool,
    pub auto_agent: bool,
    pub toon: bool,
    pub no_wait: bool,
}

#[derive(Default)]
struct Hunk {
    new_start: u64,
    new_end: u64,
    minus: Vec<String>,
    plus: Vec<String>,
}

struct CallDetail {
    tag: String,
    path: String,
    line: u64,
    hash8: String,
    snippet: String,
    redacted: bool,
}

struct SigEntry {
    path: String,
    line: u64,
    symbol: String,
    kind_tok: String,
    minus: Option<String>,
    plus: Option<String>,
    updated: Vec<CallDetail>,
    unupdated: Vec<CallDetail>,
    tests: Vec<CallDetail>,
}

struct BodyEntry {
    path: String,
    line: u64,
    symbol: String,
}

pub fn impact_help_text(prog: &str) -> String {
    format!(
        "{prog} impact (alias: diff-blast) - semantic working-tree diff blast certificate\n\
         USAGE: {prog} impact [--staged | <REV>] [-d DIR] [-e EXT] [--budget 600] [-j]"
    )
}

pub fn print_impact_help(prog: &str) {
    println!("{}", impact_help_text(prog));
}

pub fn clause_can_end_before_plus(body: &[String]) -> bool {
    !matches!(
        body.last().map(String::as_str),
        Some("-d" | "--dir" | "--budget" | "-e" | "--ext")
    )
}

pub fn parse_impact_args(args: &[String]) -> Result<Option<ImpactOpts>, String> {
    parse_impact_args_at(args, Path::new("."))
}

pub fn parse_impact_args_at(args: &[String], cwd: &Path) -> Result<Option<ImpactOpts>, String> {
    let (mut staged, mut json, mut agent, mut no_wait) = (false, false, false, false);
    let (mut rev, mut raw_dir, mut budget) = (None, None, DEFAULT_BUDGET_TOKENS);
    let mut exts = Vec::new();
    let (mut pos, mut ddash, mut i) = (Vec::new(), false, 0usize);
    while i < args.len() {
        let a = args[i].as_str();
        if ddash {
            pos.push(a);
        } else {
            match a {
                "--" => ddash = true,
                "-h" | "--help" => return Ok(None),
                "--staged" | "--cached" => staged = true,
                "-j" | "--json" => json = true,
                "-a" | "--agent" => agent = true,
                "--no-wait" => no_wait = true,
                "-d" | "--dir" => {
                    i += 1;
                    raw_dir = Some(args.get(i).ok_or("missing path after -d")?.clone());
                }
                "--budget" => {
                    i += 1;
                    budget = args
                        .get(i)
                        .ok_or("missing N")?
                        .parse::<usize>()
                        .map_err(|_| "bad --budget")?;
                }
                "-e" | "--ext" => {
                    i += 1;
                    exts.push(
                        args.get(i)
                            .ok_or("missing ext")?
                            .trim_start_matches('.')
                            .to_owned(),
                    );
                }
                s if s.starts_with("--budget=") => {
                    budget = s[9..].parse().map_err(|_| "bad --budget")?;
                }
                s if s.starts_with("--dir=") => raw_dir = Some(s[6..].to_owned()),
                s if s.starts_with('-') && s.len() > 1 => return Err(format!("unknown flag: {s}")),
                _ => pos.push(a),
            }
        }
        i += 1;
    }
    let resolve_candidate = |p: &str| -> PathBuf {
        let pb = Path::new(p);
        if pb.is_absolute() {
            pb.to_path_buf()
        } else {
            cwd.join(pb)
        }
    };
    for p in pos {
        let is_dir = resolve_candidate(p).is_dir();
        if raw_dir.is_none() && is_dir && rev.is_none() {
            raw_dir = Some(p.to_owned());
        } else if rev.is_none() {
            rev = Some(p.to_owned());
        } else if raw_dir.is_none() && is_dir {
            raw_dir = Some(p.to_owned());
        } else {
            return Err(format!("unexpected argument '{p}'"));
        }
    }
    let scope = match raw_dir {
        Some(d) => resolve_candidate(&d),
        None => {
            if cwd == Path::new(".") {
                std::env::current_dir().map_err(|e| e.to_string())?
            } else {
                cwd.to_path_buf()
            }
        }
    };
    let scope = fs::canonicalize(&scope)
        .map(client::strip_verbatim_prefix)
        .unwrap_or(scope);
    Ok(Some(ImpactOpts {
        scope,
        staged,
        rev,
        exts,
        budget_tokens: budget.max(80),
        json,
        agent,
        auto_agent: false,
        toon: false,
        no_wait,
    }))
}

fn git_root_and_diff(scope: &Path, staged: bool, rev: Option<&str>) -> Option<(PathBuf, String)> {
    let top = Command::new("git")
        .arg("-C")
        .arg(scope)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !top.status.success() {
        return None;
    }
    let raw_root = String::from_utf8_lossy(&top.stdout).trim().to_owned();
    let root = fs::canonicalize(&raw_root)
        .map(client::strip_verbatim_prefix)
        .unwrap_or_else(|_| PathBuf::from(raw_root));
    let mut args = vec![
        "-C".to_owned(),
        scope.to_string_lossy().into_owned(),
        "diff".into(),
        "--no-color".into(),
        "--no-ext-diff".into(),
        "--no-prefix".into(),
        "--unified=0".into(),
    ];
    if staged {
        args.push("--staged".into());
    } else if let Some(r) = rev {
        args.push(r.into());
    } else if Command::new("git")
        .arg("-C")
        .arg(scope)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .is_ok_and(|o| o.status.success())
    {
        args.push("HEAD".into());
    }
    args.extend(["--".into(), ".".into()]);
    let out = Command::new("git").args(&args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some((root, String::from_utf8_lossy(&out.stdout).into_owned()))
}

fn parse_unified_diff(raw: &str) -> BTreeMap<String, Vec<Hunk>> {
    let mut files: BTreeMap<String, Vec<Hunk>> = BTreeMap::new();
    let (mut cur, mut old_rel, mut cur_hunk): (Option<String>, Option<String>, Option<Hunk>) =
        (None, None, None);
    let flush =
        |cur: &mut Option<String>, ch: &mut Option<Hunk>, map: &mut BTreeMap<String, Vec<Hunk>>| {
            if let (Some(p), Some(h)) = (cur.as_ref(), ch.take()) {
                map.entry(p.clone()).or_default().push(h);
            }
        };
    for line in raw.lines() {
        if line.starts_with("diff --git ") {
            flush(&mut cur, &mut cur_hunk, &mut files);
            cur = None;
            old_rel = None;
        } else if let Some(rest) = line.strip_prefix("--- ") {
            let p = rest.trim();
            if p != "/dev/null" {
                old_rel = Some(p.to_owned());
            }
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            let p = rest.trim();
            let chosen = if p == "/dev/null" {
                old_rel.clone()
            } else {
                Some(p.to_owned())
            };
            cur = chosen.inspect(|k| {
                files.entry(k.clone()).or_default();
            });
        } else if let Some(rest) = line.strip_prefix("@@ ")
            && let Some(plus) = rest.split_once('+').map(|(_, r)| r)
        {
            flush(&mut cur, &mut cur_hunk, &mut files);
            let spec = plus.split_whitespace().next().unwrap_or("1");
            let (ns, nc) = spec
                .split_once(',')
                .map_or((spec.parse().unwrap_or(1), 1u64), |(a, b)| {
                    (a.parse().unwrap_or(1), b.parse().unwrap_or(1))
                });
            let start = ns.max(1);
            cur_hunk = Some(Hunk {
                new_start: start,
                new_end: start + nc.saturating_sub(1),
                ..Hunk::default()
            });
        } else if let Some(h) = cur_hunk.as_mut() {
            if let Some(m) = line.strip_prefix('-') {
                h.minus.push(m.to_owned());
            } else if let Some(p) = line.strip_prefix('+') {
                h.plus.push(p.to_owned());
            }
        }
    }
    flush(&mut cur, &mut cur_hunk, &mut files);
    files
}

fn decl_keyword_and_symbol(line: &str) -> Option<(&'static str, String)> {
    let t = line.trim();
    if t.starts_with("//") || t.starts_with("/*") || t.starts_with('#') && !t.starts_with("#define")
    {
        return None;
    }
    for kw in [
        "fn",
        "def",
        "func",
        "function",
        "trait",
        "interface",
        "protocol",
        "struct",
        "enum",
        "class",
        "type",
        "const",
        "static",
    ] {
        let mut s = t;
        while let Some(pos) = s.find(kw) {
            let l_ok = pos == 0
                || !s.as_bytes()[pos - 1].is_ascii_alphanumeric() && s.as_bytes()[pos - 1] != b'_';
            let r = &s[pos + kw.len()..];
            if l_ok && r.bytes().next().is_some_and(|b| b.is_ascii_whitespace()) {
                let mut rest = r.trim_start();
                if kw == "func"
                    && rest.starts_with('(')
                    && let Some(c) = rest.find(')')
                {
                    rest = rest[c + 1..].trim_start();
                }
                let sym: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if sym.len() >= 2 && !matches!(kw, "type")
                    || (!sym.is_empty() && kw == "type" && t.contains('='))
                {
                    return Some((kw, sym));
                }
            }
            s = &s[pos + kw.len()..];
        }
    }
    None
}

fn python_in_decl_header(lines: &[String], decl_idx: usize, edit_idx: usize) -> bool {
    let end = (decl_idx + 24).min(lines.len());
    let joined = lines[decl_idx..end].join("\n");
    let mask = blast::mask_non_code(&joined, "py", false);
    let mut depth = 0i32;
    let mut ln = decl_idx;
    for (i, &b) in joined.as_bytes().iter().enumerate() {
        if b == b'\n' {
            ln += 1;
            continue;
        }
        if mask[i] != blast::MASK_CODE {
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b':' if depth == 0 => return edit_idx <= ln,
            _ => {}
        }
    }
    edit_idx == decl_idx
}

fn hunk_sig_info(lines: &[String], h: &Hunk, lang: Lang) -> (bool, String, String) {
    let idx = (h.new_start as usize)
        .saturating_sub(1)
        .min(lines.len().saturating_sub(1));
    let container = (!lines.is_empty())
        .then(|| find_enclosing_header(lines, idx, lang, true, 80))
        .flatten();
    let enclosing = (!lines.is_empty())
        .then(|| find_enclosing_header(lines, idx, lang, false, 80))
        .flatten();
    if let Some((kw, sym)) = h
        .plus
        .iter()
        .chain(&h.minus)
        .find_map(|l| decl_keyword_and_symbol(l))
    {
        let const_val_only = matches!(kw, "const" | "static")
            && h.minus
                .first()
                .zip(h.plus.first())
                .is_some_and(|(m, p)| m.split('=').next() == p.split('=').next());
        return (!const_val_only, kw.to_owned(), sym);
    }
    if let Some(c_idx) = container
        && let Some((ckw, csym)) = decl_keyword_and_symbol(&lines[c_idx])
        && matches!(ckw, "struct" | "enum" | "trait" | "interface" | "protocol")
    {
        return (true, ckw.to_owned(), csym);
    }
    if !lines.is_empty() {
        for j in (idx.saturating_sub(12)..=idx).rev() {
            if let Some((kw, sym)) = decl_keyword_and_symbol(&lines[j])
                && !matches!(kw, "const" | "static")
            {
                let in_hdr = if lang == Lang::Python {
                    python_in_decl_header(lines, j, idx)
                } else {
                    !lines[j..=idx].iter().any(|l| l.contains('{'))
                };
                if in_hdr {
                    return (true, kw.to_owned(), sym);
                }
                break;
            }
        }
        if let Some((kw, sym)) = enclosing.and_then(|e| decl_keyword_and_symbol(&lines[e])) {
            return (false, kw.to_owned(), sym);
        }
    }
    (false, "file".into(), "edit".into())
}

fn read_source_lines(repo: &Path, rel: &str, staged: bool) -> Vec<String> {
    let bytes = if staged {
        Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["show", &format!(":{rel}")])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| o.stdout)
    } else {
        None
    }
    .or_else(|| {
        fs::read(repo.join(rel))
            .ok()
            .filter(|b| b.len() <= MAX_FILE_READ)
    });
    let Some(b) = bytes.filter(|b| !b[..b.len().min(8192)].contains(&0)) else {
        return Vec::new();
    };
    String::from_utf8_lossy(&b)
        .lines()
        .map(str::to_owned)
        .collect()
}

fn recent_fallback_files(
    scope: &Path,
    client: &mut Option<HelperClient>,
    exts: &[String],
) -> Vec<String> {
    if let Some(c) = client.as_mut() {
        let mut req = json!({
            "op": "recent",
            "scope": scope,
            "since_secs": RECENT_WINDOW_SECS,
            "limit": 24,
            "not_path_words": crate::DEFAULT_AGENT_ARTIFACTS,
        });
        let cachedir_globs = crate::multi_scope::cachedir_tag_not_globs(scope);
        if !cachedir_globs.is_empty() {
            req["not_globs"] = cachedir_globs.into();
        }
        if let Ok(r) = c.request(req)
            && let Some(arr) = r["f"].as_array()
        {
            return arr
                .iter()
                .filter_map(|v| v[0].as_str().or_else(|| v.as_str()).map(str::to_owned))
                .filter(|p| exts.is_empty() || exts.iter().any(|e| p.ends_with(&format!(".{e}"))))
                .collect();
        }
    }
    Vec::new()
}

fn push_caller_file_context(buf: &mut String, base: &Path, d: &CallDetail, max_chars: usize) {
    if d.redacted || crate::pack::is_secret_rel(&d.path) {
        return;
    }
    let full = base.join(&d.path);
    if classify_sensitive_file(&full) {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(&full) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_FILE_READ as u64 {
        return;
    }
    let Ok(bytes) = fs::read(&full) else {
        return;
    };
    if bytes[..bytes.len().min(8192)].contains(&0) {
        return;
    }
    let text = String::from_utf8_lossy(&bytes);
    let body = text.strip_suffix('\n').unwrap_or(&text);
    let raw_lines: Vec<String> = if body.is_empty() {
        Vec::new()
    } else {
        body.split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_owned())
            .collect()
    };
    let total = raw_lines.len();
    if total == 0 || total > MAX_IMPACT_CALLER_CONTEXT_LINES {
        return;
    }
    let mut any_redacted = false;
    for (idx, raw) in raw_lines.iter().enumerate() {
        let ln = idx as u64 + 1;
        let red = redact_secret_line(raw);
        if red.as_ref() != raw.as_str() {
            any_redacted = true;
        }
        if ln == d.line {
            continue;
        }
        let (clean, _) = blast::sanitize_block_line(red.as_ref(), max_chars);
        buf.push_str(&format!("    {ln}- {clean}\n"));
    }
    if !any_redacted {
        let file_hash8 = crate::patch_check::range_hash(&raw_lines);
        buf.push_str(&format!(
            "    # [L1-L{total}@{file_hash8} lines={total} eof]\n"
        ));
    } else {
        buf.push_str(&format!("    # [L1-L{total} lines={total} eof]\n"));
    }
}

fn connect_helper(client: &mut Option<HelperClient>, tried: &mut bool) {
    if !std::env::var_os("HYPERDRIVE_TIER0").is_some_and(|v| v == "1")
        && client.is_none()
        && !*tried
    {
        *tried = true;
        if let Ok(c) = HelperClient::connect_or_spawn() {
            *client = Some(c);
        }
    }
}

pub fn run_impact_with_client(
    _prog: &str,
    opts: ImpactOpts,
    out: &mut impl Write,
    shared: &mut Option<HelperClient>,
    tried: &mut bool,
) -> Result<i32, String> {
    connect_helper(shared, tried);
    let (base, diff_map, used_git) =
        match git_root_and_diff(&opts.scope, opts.staged, opts.rev.as_deref()) {
            Some((r, raw)) => (r, parse_unified_diff(&raw), true),
            None => (
                opts.scope.clone(),
                recent_fallback_files(&opts.scope, shared, &opts.exts)
                    .into_iter()
                    .map(|p| (p, Vec::new()))
                    .collect(),
                false,
            ),
        };
    let mut ranges: HashMap<String, Vec<(u64, u64)>> = HashMap::new();
    let (mut sigs, mut bodies, mut secrets_added, mut total_us) =
        (Vec::new(), Vec::new(), 0usize, 0u64);
    for (rel, hunks) in &diff_map {
        if !opts.exts.is_empty() && !opts.exts.iter().any(|e| rel.ends_with(&format!(".{e}"))) {
            continue;
        }
        for h in hunks {
            ranges
                .entry(rel.clone())
                .or_default()
                .push((h.new_start, h.new_end));
        }
        if classify_sensitive_file(&base.join(rel)) {
            if hunks.iter().any(|h| !h.plus.is_empty()) || !used_git {
                secrets_added += 1;
            }
            bodies.push(BodyEntry {
                path: rel.clone(),
                line: 1,
                symbol: "[redacted-secret]".into(),
            });
            continue;
        }
        let lines = read_source_lines(&base, rel, opts.staged);
        let lang = Lang::from_rel_path(rel);
        let (mut seen_sym, mut added_body) = (HashSet::new(), HashSet::new());
        if hunks.is_empty() && !used_git {
            bodies.push(BodyEntry {
                path: rel.clone(),
                line: 1,
                symbol: "recent".into(),
            });
            continue;
        }
        for h in hunks {
            for p in &h.plus {
                if redact_secret_line(p) != *p {
                    secrets_added += 1;
                }
            }
            let (is_sig, kw, sym) = hunk_sig_info(&lines, h, lang);
            if is_sig && seen_sym.insert(sym.clone()) {
                let sanitize = |l: &str| {
                    crate::grep::micro_line(&sanitize_code_line(&redact_secret_line(l)), 140)
                };
                sigs.push(SigEntry {
                    path: rel.clone(),
                    line: h.new_start,
                    symbol: sym,
                    kind_tok: kw,
                    minus: h.minus.first().map(|l| sanitize(l)),
                    plus: h.plus.first().map(|l| sanitize(l)),
                    updated: Vec::new(),
                    unupdated: Vec::new(),
                    tests: Vec::new(),
                });
            } else if !is_sig && !seen_sym.contains(&sym) && added_body.insert(sym.clone()) {
                bodies.push(BodyEntry {
                    path: rel.clone(),
                    line: h.new_start,
                    symbol: sym,
                });
            }
        }
    }
    let mut exact = sigs.len() <= MAX_SIG_PROBES;
    for sc in sigs.iter_mut().take(MAX_SIG_PROBES) {
        if let Ok(res) =
            blast::probe_impact_callers(shared, &base, &sc.symbol, &opts.exts, opts.no_wait)
        {
            exact &= res.exact;
            total_us = total_us.saturating_add(res.us);
            for s in res.sites {
                if s.path == sc.path && s.line == sc.line {
                    continue;
                }
                let tag = if s.redacted {
                    format!("<redacted> ({})", s.path)
                } else {
                    format!("{}:{}", s.path, s.line)
                };
                let detail = CallDetail {
                    tag,
                    path: s.path,
                    line: s.line,
                    hash8: s.line_hash8,
                    snippet: s.snippet,
                    redacted: s.redacted,
                };
                if s.is_test {
                    sc.tests.push(detail);
                } else if !detail.redacted
                    && ranges.get(&detail.path).is_some_and(|rs| {
                        rs.iter()
                            .any(|&(a, b)| detail.line >= a && detail.line <= b)
                    })
                {
                    sc.updated.push(detail);
                } else {
                    sc.unupdated.push(detail);
                }
            }
        }
    }
    let files_changed = diff_map.len();
    if opts.json || (opts.agent && !opts.toon) {
        let format_detail = |d: &CallDetail, sym: &str, max_chars: usize| -> Option<Value> {
            if d.redacted || d.snippet.is_empty() {
                return None;
            }
            let red = redact_secret_line(&d.snippet);
            if red.as_ref() != d.snippet {
                return None;
            }
            let safe = sanitize_code_line(red.as_ref());
            let ext = Path::new(&d.path)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("rs");
            let (code, elided) = blast::center_on_symbol_for_ext(&safe, sym, max_chars, ext);
            let mut obj = json!({"path": d.path, "line": d.line, "code": code, "windowed": elided});
            if !d.hash8.is_empty() {
                obj["hash8"] = d.hash8.clone().into();
            }
            Some(obj)
        };
        let j_sigs: Vec<Value> = sigs
            .iter()
            .map(|s| {
                fn detail_tags(xs: &[CallDetail]) -> Vec<&str> {
                    xs.iter().map(|d| d.tag.as_str()).collect()
                }
                let mut obj = json!({
                    "path": s.path,
                    "line": s.line,
                    "kind": s.kind_tok,
                    "symbol": s.symbol,
                    "minus": s.minus,
                    "plus": s.plus,
                    "updated_in_diff": detail_tags(&s.updated),
                    "unupdated_callers": detail_tags(&s.unupdated),
                    "affected_tests": detail_tags(&s.tests),
                });
                if s.unupdated.len() <= 12 {
                    let max_chars = if s.unupdated.len() <= 4 { 300 } else { 220 };
                    let exs: Vec<Value> = s
                        .updated
                        .iter()
                        .filter_map(|d| format_detail(d, &s.symbol, max_chars))
                        .take(2)
                        .collect();
                    if !exs.is_empty() {
                        obj["updated_examples"] = Value::Array(exs);
                    }
                    let unupd: Vec<Value> = s
                        .unupdated
                        .iter()
                        .filter_map(|d| format_detail(d, &s.symbol, max_chars))
                        .collect();
                    if !unupd.is_empty() {
                        obj["unupdated_details"] = Value::Array(unupd);
                    }
                    if s.tests.len() <= 6 {
                        let tds: Vec<Value> = s
                            .tests
                            .iter()
                            .filter_map(|d| format_detail(d, &s.symbol, max_chars))
                            .collect();
                        if !tds.is_empty() {
                            obj["affected_test_details"] = Value::Array(tds);
                        }
                    }
                }
                obj
            })
            .collect();
        let j_bodies: Vec<Value> = bodies
            .iter()
            .map(|b| json!({"path":b.path,"line":b.line,"symbol":b.symbol}))
            .collect();
        serde_json::to_writer(&mut *out, &json!({"base":base.to_string_lossy(),"files_changed":files_changed,"sig_changed_count":sigs.len(),"body_only_count":bodies.len(),"secrets_added":secrets_added,"exact":exact,"sig_changed":j_sigs,"body_only":j_bodies,"us":total_us})).map_err(|e| e.to_string())?;
        out.write_all(b"\n").map_err(|e| e.to_string())?;
    } else {
        let cap_join = |xs: &[CallDetail], lim: usize| {
            let shown: Vec<&str> = xs.iter().take(lim).map(|d| d.tag.as_str()).collect();
            if xs.len() <= lim {
                shown.join(", ")
            } else {
                format!("{}, +{} more", shown.join(", "), xs.len() - lim)
            }
        };
        let render = |lim: usize, with_details: bool, ctx_mode: u8| -> String {
            let mut s = format!(
                "# impact base={} files_changed={} sig_changed={} body_only={} secrets_added={} exact={exact}\n",
                base.to_string_lossy(),
                files_changed,
                sigs.len(),
                bodies.len(),
                secrets_added
            );
            for sc in &sigs {
                s.push_str(&format!(
                    "## SIG_CHANGED {}:{} {} {}\n",
                    sc.path, sc.line, sc.kind_tok, sc.symbol
                ));
                if let Some(m) = &sc.minus {
                    s.push_str(&format!("- {m}\n"));
                }
                if let Some(p) = &sc.plus {
                    s.push_str(&format!("+ {p}\n"));
                }
                let edit_ready = sc.unupdated.len() <= 12;
                let max_chars = if sc.unupdated.len() <= 4 { 300 } else { 220 };
                let push_site_line =
                    |buf: &mut String, d: &CallDetail, prefix: &str, with_hash: bool| {
                        if d.redacted || d.snippet.is_empty() {
                            return;
                        }
                        let red = redact_secret_line(&d.snippet);
                        if red.as_ref() != d.snippet {
                            return;
                        }
                        let safe = sanitize_code_line(red.as_ref());
                        let ext = Path::new(&d.path)
                            .extension()
                            .and_then(|s| s.to_str())
                            .unwrap_or("rs");
                        let (centered, elided) =
                            blast::center_on_symbol_for_ext(&safe, &sc.symbol, max_chars, ext);
                        let sigil = if with_hash && elided { '~' } else { ':' };
                        if with_hash && !d.hash8.is_empty() {
                            buf.push_str(&format!(
                                "  {prefix}{}:{}@{}{sigil} {centered}\n",
                                d.path, d.line, d.hash8
                            ));
                        } else {
                            buf.push_str(&format!(
                                "  {prefix}{}:{}{sigil} {centered}\n",
                                d.path, d.line
                            ));
                        }
                    };
                if !sc.updated.is_empty() {
                    s.push_str(&format!(
                        "updated_in_diff ({}): {}\n",
                        sc.updated.len(),
                        cap_join(&sc.updated, lim)
                    ));
                    if with_details && edit_ready {
                        for d in sc
                            .updated
                            .iter()
                            .filter(|d| !d.redacted && !d.snippet.is_empty())
                            .take(2)
                        {
                            push_site_line(&mut s, d, "ex ", false);
                        }
                    }
                }
                if !sc.unupdated.is_empty() {
                    s.push_str(&format!(
                        "UNUPDATED_CALLERS ({}): {}\n",
                        sc.unupdated.len(),
                        cap_join(&sc.unupdated, lim)
                    ));
                    if with_details && edit_ready {
                        let emit_ctx = ctx_mode >= 1 && sc.unupdated.len() <= 6;
                        let mut seen_ctx: HashSet<&str> = HashSet::new();
                        for d in sc.unupdated.iter().take(lim) {
                            push_site_line(&mut s, d, "", true);
                            if emit_ctx
                                && !d.redacted
                                && !d.snippet.is_empty()
                                && redact_secret_line(&d.snippet).as_ref() == d.snippet
                                && seen_ctx.insert(d.path.as_str())
                            {
                                push_caller_file_context(&mut s, &base, d, max_chars);
                            }
                        }
                    }
                }
                if !sc.tests.is_empty() {
                    s.push_str(&format!(
                        "AFFECTED_TESTS ({}): {}\n",
                        sc.tests.len(),
                        cap_join(&sc.tests, lim)
                    ));
                    if with_details && edit_ready && sc.tests.len() <= 6 {
                        let emit_ctx =
                            ctx_mode >= 2 && sc.unupdated.len() <= 6 && sc.tests.len() <= 3;
                        let mut seen_ctx: HashSet<&str> = HashSet::new();
                        for d in sc.tests.iter().take(lim) {
                            push_site_line(&mut s, d, "", true);
                            if emit_ctx
                                && !d.redacted
                                && !d.snippet.is_empty()
                                && redact_secret_line(&d.snippet).as_ref() == d.snippet
                                && seen_ctx.insert(d.path.as_str())
                            {
                                push_caller_file_context(&mut s, &base, d, max_chars);
                            }
                        }
                    }
                }
            }
            for b in bodies.iter().take(lim * 2) {
                s.push_str(&format!(
                    "## BODY_ONLY {}:{} {}\n",
                    b.path, b.line, b.symbol
                ));
            }
            if bodies.len() > lim * 2 {
                s.push_str(&format!(
                    "# +{} more body_only edits\n",
                    bodies.len() - lim * 2
                ));
            }
            s.push_str("# end\n");
            s
        };
        let budget = opts.budget_tokens * 4;
        let mut txt = render(12, true, 2);
        for &(lim, details, ctx_mode) in &[
            (12, true, 1),
            (12, true, 0),
            (6, true, 0),
            (3, true, 0),
            (1, true, 0),
            (6, false, 0),
            (3, false, 0),
            (1, false, 0),
        ] {
            if txt.len() <= budget {
                break;
            }
            txt = render(lim, details, ctx_mode);
        }
        out.write_all(txt.as_bytes()).map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(0)
}
