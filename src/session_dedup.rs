//! Compaction-guarded intra-session `mtime_ns` + `FNV-1a` context deduplicator (`EXP-W20-3`).
//!
//! Active only when an explicit session ID env var is set AND `HYP_SESSION_DEDUP=1` (or `--dedup`),
//! unless bypassed via `--full` or `HYP_NO_DEDUP=1`. Unchanged `>= 6`-line blocks within TTL
//! (`180s`, `<= 8` ops) collapse to their signature line + `# [La-Lb unchanged sha=xxxxxxxx; pass --full to re-emit]`.

use crate::tier0::{REDACTED, is_secret_file};
use crate::toon_sigil::split_agent_line;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const TTL_SECS: u64 = 180;
const TTL_OPS: u64 = 8;
const VERIFIED_EDIT_TTL_OPS: u64 = 3;
const MIN_DEDUP_LINES: usize = 6;
const MAX_ENTRIES: usize = 256;
const MAX_LEDGER_BYTES: usize = 32 * 1024;
const MAX_STAT_BYTES: u64 = 4 * 1024 * 1024;
const SESSION_ENV_VARS: [&str; 6] = [
    "CLAUDE_SESSION_ID",
    "ANTIGRAVITY_CONVERSATION_ID",
    "ANTIGRAVITY_TRAJECTORY_ID",
    "GROK_SESSION_ID",
    "CODEX_THREAD_ID",
    "HERMES_SESSION",
];

#[derive(Debug, Clone, Copy, Default)]
pub struct DedupPolicy {
    pub full: bool,
    pub explicit_dedup: bool,
}

#[derive(Debug, Clone)]
struct SeenEntry {
    path_hash: u64,
    start_line: u64,
    end_line: u64,
    mtime_ns: u128,
    size_bytes: u64,
    content_fnv1a64: u64,
    seen_unix: u64,
    seen_op: u64,
    verified_edit: bool,
}

#[derive(Debug, Default)]
struct Ledger {
    op_seq: u64,
    entries: Vec<SeenEntry>,
}

fn env_truthy(name: &str) -> bool {
    env::var_os(name).is_some_and(|v| {
        let s = v.to_string_lossy();
        s == "1" || s.eq_ignore_ascii_case("true")
    })
}

fn active_session_id() -> Option<String> {
    SESSION_ENV_VARS.iter().find_map(|n| {
        env::var_os(n)
            .map(|v| v.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty() && s != "0")
    })
}

pub fn has_active_session() -> bool {
    active_session_id().is_some()
}

pub fn is_active(policy: DedupPolicy) -> bool {
    !policy.full
        && !env_truthy("HYP_NO_DEDUP")
        && active_session_id().is_some()
        && (policy.explicit_dedup || env_truthy("HYP_SESSION_DEDUP"))
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn short_sha8(h: u64) -> String {
    format!("{:08x}", ((h >> 32) as u32) ^ (h as u32))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn uid_tag() -> String {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() }.to_string()
    }
    #[cfg(not(unix))]
    {
        env::var("USERNAME").unwrap_or_else(|_| "0".into())
    }
}

fn runtime_dir() -> PathBuf {
    env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir)
}

fn ledger_path(session_id: &str) -> PathBuf {
    runtime_dir().join(format!(
        "hyp-seen-{}-{:016x}.json",
        uid_tag(),
        fnv1a64(session_id.as_bytes())
    ))
}

fn encode_ledger(ledger: &Ledger) -> Vec<u8> {
    let rows: Vec<Value> = ledger
        .entries
        .iter()
        .map(|e| {
            json!([
                e.path_hash,
                e.start_line,
                e.end_line,
                (e.mtime_ns >> 64) as u64,
                e.mtime_ns as u64,
                e.size_bytes,
                e.content_fnv1a64,
                e.seen_unix,
                e.seen_op,
                u64::from(e.verified_edit),
            ])
        })
        .collect();
    serde_json::to_vec(&json!({"op_seq": ledger.op_seq, "entries": rows})).unwrap_or_default()
}

fn load_ledger(path: &Path) -> Ledger {
    let Ok(bytes) = fs::read(path) else {
        return Ledger::default();
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return Ledger::default();
    };
    let op_seq = v["op_seq"].as_u64().unwrap_or(0);
    let entries = v["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let a = row.as_array().filter(|x| x.len() == 9 || x.len() == 10)?;
            let hi = u128::from(a[3].as_u64()?);
            let lo = u128::from(a[4].as_u64()?);
            let verified_edit = a.get(9).and_then(Value::as_u64) == Some(1);
            Some(SeenEntry {
                path_hash: a[0].as_u64()?,
                start_line: a[1].as_u64()?,
                end_line: a[2].as_u64()?,
                mtime_ns: (hi << 64) | lo,
                size_bytes: a[5].as_u64()?,
                content_fnv1a64: a[6].as_u64()?,
                seen_unix: a[7].as_u64()?,
                seen_op: a[8].as_u64()?,
                verified_edit,
            })
        })
        .collect();
    Ledger { op_seq, entries }
}

fn save_ledger(path: &Path, ledger: &mut Ledger) {
    while ledger.entries.len() > MAX_ENTRIES {
        ledger.entries.remove(0);
    }
    let mut bytes = encode_ledger(ledger);
    while bytes.len() > MAX_LEDGER_BYTES && !ledger.entries.is_empty() {
        ledger.entries.remove(0);
        bytes = encode_ledger(ledger);
    }
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    if fs::write(&tmp, &bytes).is_ok() {
        let _ = fs::rename(&tmp, path);
    } else {
        let _ = fs::remove_file(&tmp);
    }
}

pub fn run_dedup_cli(args: &[String], out: &mut impl Write) -> Result<i32, String> {
    let (mut reset, mut all, mut status, mut json) = (false, false, false, false);
    for a in args {
        match a.as_str() {
            "--reset" | "-r" => reset = true,
            "--all" => all = true,
            "--status" | "-s" => status = true,
            "-j" | "--json" => json = true,
            "-h" | "--help" => {
                writeln!(out, "hyp dedup [--reset [--all]|--status|-j]")
                    .map_err(|e| e.to_string())?;
                return Ok(0);
            }
            other => return Err(format!("unknown dedup flag: {other}")),
        }
    }
    if all && reset {
        let prefix = format!("hyp-seen-{}-", uid_tag());
        let mut removed = 0usize;
        if let Ok(rd) = fs::read_dir(runtime_dir()) {
            for ent in rd.flatten() {
                if ent.file_name().to_string_lossy().starts_with(&prefix)
                    && fs::remove_file(ent.path()).is_ok()
                {
                    removed += 1;
                }
            }
        }
        writeln!(out, "reset {removed} session ledger(s)").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let Some(sid) = active_session_id() else {
        writeln!(out, "no active session ledger").map_err(|e| e.to_string())?;
        return Ok(0);
    };
    let path = ledger_path(&sid);
    if reset || !status {
        let existed = path.exists();
        if existed {
            let _ = fs::remove_file(&path);
        }
        let msg = if json {
            format!("{{\"reset\":{existed}}}")
        } else if existed {
            "dedup ledger reset".into()
        } else {
            "no active session ledger".into()
        };
        writeln!(out, "{msg}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let ledger = load_ledger(&path);
    if json {
        writeln!(
            out,
            "{{\"op_seq\":{},\"entries\":{}}}",
            ledger.op_seq,
            ledger.entries.len()
        )
    } else {
        writeln!(
            out,
            "dedup op_seq={} entries={}",
            ledger.op_seq,
            ledger.entries.len()
        )
    }
    .map_err(|e| e.to_string())?;
    Ok(0)
}

fn file_sig(abs: &Path) -> Option<(u128, u64, u64)> {
    let name = abs.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if is_secret_file(name) {
        return None;
    }
    let meta = fs::metadata(abs).ok()?;
    if !meta.is_file() || meta.len() > MAX_STAT_BYTES {
        return None;
    }
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Some((mtime_ns, meta.len(), fnv1a64(&fs::read(abs).ok()?)))
}

fn check_and_record(
    ledger: &mut Ledger,
    abs: &Path,
    start: u64,
    end: u64,
    allow_short_verified_edit: bool,
) -> Option<(String, bool)> {
    if end < start {
        return None;
    }
    let long_enough = (end - start + 1) >= MIN_DEDUP_LINES as u64;
    if !long_enough && !allow_short_verified_edit {
        return None;
    }
    let (mtime_ns, size_bytes, content_hash) = file_sig(abs)?;
    let canon = fs::canonicalize(abs).unwrap_or_else(|_| abs.to_path_buf());
    let path_hash = fnv1a64(canon.to_string_lossy().as_bytes());
    let now = now_unix_secs();
    if let Some(pos) = ledger
        .entries
        .iter()
        .position(|e| e.path_hash == path_hash && start >= e.start_line && end <= e.end_line)
    {
        let e = &ledger.entries[pos];
        let max_ops = if e.verified_edit {
            VERIFIED_EDIT_TTL_OPS
        } else {
            TTL_OPS
        };
        let fresh = now.saturating_sub(e.seen_unix) <= TTL_SECS
            && ledger.op_seq.saturating_sub(e.seen_op) <= max_ops;
        if fresh
            && e.mtime_ns == mtime_ns
            && e.size_bytes == size_bytes
            && e.content_fnv1a64 == content_hash
            && (e.verified_edit || long_enough)
        {
            return Some((short_sha8(content_hash), e.verified_edit));
        }
        if !fresh
            || e.mtime_ns != mtime_ns
            || e.size_bytes != size_bytes
            || e.content_fnv1a64 != content_hash
        {
            ledger.entries.remove(pos);
        }
    }
    if !long_enough {
        return None;
    }
    ledger.entries.push(SeenEntry {
        path_hash,
        start_line: start,
        end_line: end,
        mtime_ns,
        size_bytes,
        content_fnv1a64: content_hash,
        seen_unix: now,
        seen_op: ledger.op_seq,
        verified_edit: false,
    });
    None
}

/// Purges stale session-dedup ranges for `canon_path` and, when `HYP_SESSION_DEDUP` is active,
/// records the post-edit `(new_start..=new_end, mtime_ns, size_bytes, fnv1a64)` as a verified edit
/// so immediate paranoid post-edit re-slices within `<= 3` ops collapse to a 1-line confirmation.
pub fn record_edit(canon_path: &Path, new_start: usize, new_end: usize, new_text: &str) {
    let Some(sid) = active_session_id() else {
        return;
    };
    let canon = fs::canonicalize(canon_path).unwrap_or_else(|_| canon_path.to_path_buf());
    let path_hash = fnv1a64(canon.to_string_lossy().as_bytes());
    let lpath = ledger_path(&sid);
    let mut ledger = load_ledger(&lpath);
    let before = ledger.entries.len();
    ledger.entries.retain(|e| e.path_hash != path_hash);
    let mut changed = ledger.entries.len() != before;

    if is_active(DedupPolicy::default())
        && let Some((mtime_ns, size_bytes, content_hash)) = file_sig(&canon)
    {
        let (start_line, end_line) = if new_start >= 1 && new_end >= new_start {
            (new_start as u64, new_end as u64)
        } else {
            let total = if new_text.is_empty() {
                fs::read_to_string(&canon)
                    .map(|s| s.lines().count().max(1))
                    .unwrap_or(1)
            } else {
                new_text.lines().count().max(1)
            };
            (1u64, total as u64)
        };
        ledger.op_seq = ledger.op_seq.saturating_add(1);
        ledger.entries.push(SeenEntry {
            path_hash,
            start_line,
            end_line,
            mtime_ns,
            size_bytes,
            content_fnv1a64: content_hash,
            seen_unix: now_unix_secs(),
            seen_op: ledger.op_seq,
            verified_edit: true,
        });
        changed = true;
    }
    if changed {
        save_ledger(&lpath, &mut ledger);
    }
}

/// Removes all cached dedup ranges for `canon_path` (e.g. after rollback or external mutation).
pub fn invalidate_path(canon_path: &Path) {
    let Some(sid) = active_session_id() else {
        return;
    };
    let canon = fs::canonicalize(canon_path).unwrap_or_else(|_| canon_path.to_path_buf());
    let path_hash = fnv1a64(canon.to_string_lossy().as_bytes());
    let lpath = ledger_path(&sid);
    let mut ledger = load_ledger(&lpath);
    let before = ledger.entries.len();
    ledger.entries.retain(|e| e.path_hash != path_hash);
    if ledger.entries.len() != before {
        save_ledger(&lpath, &mut ledger);
    }
}

pub(crate) enum EditHookMeta {
    PatchSingle { path: PathBuf },
    PatchSpec { root: PathBuf, spec: Option<String> },
    Rename { scope: PathBuf },
}

pub(crate) fn extract_edit_meta(mode: &crate::CommandMode) -> Option<EditHookMeta> {
    if !has_active_session() {
        return None;
    }
    match mode {
        crate::CommandMode::Patch(opts) if !opts.dry_run => {
            if opts.spec.is_some() || opts.apply || (opts.start_line == 0 && opts.verify.is_some())
            {
                let root = opts
                    .root
                    .clone()
                    .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
                Some(EditHookMeta::PatchSpec {
                    root,
                    spec: opts.spec.clone(),
                })
            } else if !opts.raw_path.is_empty() {
                Some(EditHookMeta::PatchSingle {
                    path: opts.path.clone(),
                })
            } else {
                None
            }
        }
        crate::CommandMode::Rename(opts) if !opts.dry_run => Some(EditHookMeta::Rename {
            scope: opts.scope.clone(),
        }),
        _ => None,
    }
}

fn parse_spec_candidate_paths(root: &Path, raw_spec: &str) -> Vec<PathBuf> {
    let text = if let Ok(from_file) = fs::read_to_string(raw_spec) {
        from_file
    } else if let Ok(from_root) = fs::read_to_string(root.join(raw_spec)) {
        from_root
    } else {
        raw_spec.to_owned()
    };
    let mut out = Vec::new();
    let mut push_rel = |rel: &str| {
        let trimmed = rel.trim();
        if trimmed.is_empty() || trimmed == "/dev/null" {
            return;
        }
        let p = Path::new(trimmed);
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            root.join(p)
        };
        if !out.contains(&abs) {
            out.push(abs);
        }
    };
    if let Ok(v) = serde_json::from_str::<Value>(text.trim()) {
        for key in ["hunks", "files", "edits", "patches"] {
            if let Some(arr) = v.get(key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(p) = item
                        .get("path")
                        .or_else(|| item.get("file"))
                        .and_then(Value::as_str)
                    {
                        push_rel(p);
                    }
                }
            }
        }
        return out;
    }
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("@@ ")
            && !rest.starts_with('-')
        {
            let tok = rest.split_whitespace().next().unwrap_or("");
            let path = tok.split('@').next().unwrap_or(tok);
            push_rel(path);
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            let tok = rest.split('\t').next().unwrap_or(rest).trim();
            let stripped = tok
                .strip_prefix("b/")
                .filter(|s| !root.join(tok).exists() && root.join(s).exists())
                .unwrap_or(tok);
            push_rel(stripped);
        }
    }
    out
}

pub(crate) fn record_edits_from_command(meta: &EditHookMeta, code: i32, output: &[u8]) {
    let text = String::from_utf8_lossy(output);
    let rolled_back = text.contains("rolled_back=true") || text.contains("\"rolled_back\":true");
    let already_applied =
        text.contains(" already-applied") || text.contains("\"already_applied\":true");
    if already_applied {
        return;
    }
    match meta {
        EditHookMeta::PatchSingle { path } => {
            if rolled_back || code != 0 {
                invalidate_path(path);
                return;
            }
            let (mut start, mut end) = (0usize, 0usize);
            if let Some(first) = text.lines().next()
                && let Some(pos) = first.find(" lines=")
            {
                let span = first[pos + 7..].split_whitespace().next().unwrap_or("");
                if let Some((a, b)) = span.split_once('-')
                    && let (Ok(sa), Ok(sb)) = (a.parse::<usize>(), b.parse::<usize>())
                {
                    start = sa;
                    end = sb;
                }
            }
            if let Ok(body) = fs::read_to_string(path) {
                let total = body.lines().count().max(1);
                if start == 0 || end < start || end > total {
                    start = 1;
                    end = total;
                }
                record_edit(path, start, end, &body);
            }
        }
        EditHookMeta::PatchSpec { root, spec } => {
            let mut paths = Vec::new();
            if let Ok(v) = serde_json::from_str::<Value>(text.trim())
                && let Some(arr) = v.get("files").and_then(Value::as_array)
            {
                for item in arr {
                    if let Some(rel) = item.as_str() {
                        let p = Path::new(rel);
                        paths.push(if p.is_absolute() {
                            p.to_path_buf()
                        } else {
                            root.join(p)
                        });
                    }
                }
            }
            if paths.is_empty()
                && let Some(raw_spec) = spec
            {
                paths = parse_spec_candidate_paths(root, raw_spec);
            }
            for abs in paths {
                if rolled_back || code != 0 {
                    invalidate_path(&abs);
                } else if let Ok(body) = fs::read_to_string(&abs) {
                    let total = body.lines().count().max(1);
                    record_edit(&abs, 1, total, &body);
                }
            }
        }
        EditHookMeta::Rename { scope } => {
            let mut paths = Vec::new();
            if let Ok(v) = serde_json::from_str::<Value>(text.trim()) {
                if let Some(arr) = v.get("files").and_then(Value::as_array) {
                    for item in arr {
                        if let Some(rel) = item.get("path").and_then(Value::as_str) {
                            paths.push(scope.join(rel));
                        }
                    }
                }
            } else {
                for line in text.lines() {
                    if let Some(rest) = line.strip_prefix("updated (")
                        && let Some((_, list)) = rest.split_once("): ")
                    {
                        for item in list.split(", ") {
                            if let Some((rel, _)) = item.rsplit_once(':') {
                                paths.push(scope.join(rel));
                            }
                        }
                    }
                }
            }
            for abs in paths {
                if rolled_back || code != 0 {
                    invalidate_path(&abs);
                } else if let Ok(body) = fs::read_to_string(&abs) {
                    let total = body.lines().count().max(1);
                    record_edit(&abs, 1, total, &body);
                }
            }
        }
    }
}

fn stub_line(start: u64, end: u64, sha: &str) -> String {
    format!("# [L{start}-L{end} unchanged sha={sha}; pass --full to re-emit]")
}

fn verified_edit_slice_line(target: &str, start: u64, end: u64, sha: &str) -> String {
    format!("## {target} L{start}-L{end} @{sha} [verified-edit unchanged; pass --full to re-emit]")
}

fn dedup_agent_line_slice(ledger: &mut Ledger, abs: &Path, lines: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0usize;
    while i < lines.len() {
        let Some((first_n, _, _)) = split_agent_line(&lines[i]) else {
            out.push(lines[i].clone());
            i += 1;
            continue;
        };
        let mut end_idx = i;
        let mut last_n = first_n;
        while end_idx + 1 < lines.len()
            && split_agent_line(&lines[end_idx + 1]).is_some_and(|(n, _, _)| n == last_n + 1)
        {
            last_n += 1;
            end_idx += 1;
        }
        if (end_idx - i + 1) >= MIN_DEDUP_LINES
            && lines[i..=end_idx].iter().all(|l| l != REDACTED)
            && let Some((sha, _)) = check_and_record(ledger, abs, first_n, last_n, false)
        {
            out.push(lines[i].clone());
            out.push(stub_line(first_n + 1, last_n, &sha));
        } else {
            out.extend_from_slice(&lines[i..=end_idx]);
        }
        i = end_idx + 1;
    }
    out
}

fn parse_header_base(line: &str) -> Option<PathBuf> {
    let rest = &line[line.find(" base=")? + 6..];
    if let Some(after_q) = rest.strip_prefix('"') {
        let end = after_q.find('"')? + 1;
        return serde_json::from_str::<String>(&rest[..=end])
            .ok()
            .map(PathBuf::from);
    }
    Some(PathBuf::from(rest.split_whitespace().next()?))
}

fn resolve_rel(base: &Path, raw: &str, prefixes: &HashMap<String, String>) -> PathBuf {
    if let Some((a, t)) = raw.split_once('/')
        && let Some(p) = prefixes.get(a)
    {
        return base.join(p).join(t);
    }
    base.join(raw)
}

fn parse_toon_file_header(line: &str) -> Option<&str> {
    if line.starts_with('#') || split_agent_line(line).is_some() || !line.ends_with(':') {
        return None;
    }
    let b = line.strip_suffix(':')?.trim_end();
    let no_count = if let Some(pos) = b.rfind(" (")
        && let Some(num_str) = b[pos + 2..].strip_suffix(')')
        && num_str.parse::<u64>().is_ok()
    {
        b[..pos].trim_end()
    } else {
        b
    };
    let (after_badge, _) = crate::toon_sigil::strip_toon_file_badge(no_count);
    if after_badge.len() < no_count.len() {
        return Some(after_badge.trim_end());
    }
    let stripped = if let Some(pos) = after_badge
        .rfind(" [")
        .filter(|&p| p > 0 && after_badge.ends_with(']'))
    {
        after_badge[..pos].trim_end()
    } else {
        after_badge
    };
    Some(stripped.strip_suffix(" [def]").unwrap_or(stripped))
}

fn parse_slice_header(line: &str) -> Option<(&str, &str, u64, u64)> {
    let mut parts = line.strip_prefix("## ")?.split_whitespace();
    let target = parts.next()?;
    if line.contains("(folded ")
        || (target.contains('/') && target.chars().all(|c| c.is_ascii_digit() || c == '/'))
    {
        return None;
    }
    let (s, e) = parts.next()?.strip_prefix('L')?.split_once("-L")?;
    let rel = match target.rfind('#') {
        Some(pos) if pos > 0 && target.as_bytes()[pos - 1] != b'/' => &target[..pos],
        _ => target,
    };
    Some((target, rel, s.parse().ok()?, e.parse().ok()?))
}

fn dedup_toon(ledger: &mut Ledger, text: &str) -> String {
    let raw: Vec<&str> = text.lines().collect();
    let mut out = Vec::with_capacity(raw.len());
    let (mut base, mut prefixes, mut i) = (None::<PathBuf>, HashMap::new(), 0usize);
    while i < raw.len() {
        let line = raw[i];
        if let Some(p_rest) = line.strip_prefix("# p ") {
            for tok in p_rest.split_whitespace() {
                if let Some((k, v)) = tok.split_once('=')
                    && k.starts_with('@')
                {
                    prefixes.insert(k.to_owned(), v.to_owned());
                }
            }
            out.push(line.to_owned());
            i += 1;
        } else if line.starts_with('#') && !line.starts_with("## ") {
            if let Some(b) = parse_header_base(line) {
                base = Some(b);
                prefixes.clear();
            }
            out.push(line.to_owned());
            i += 1;
        } else if let Some((target, rel, start, end)) = parse_slice_header(line)
            && let Some(b) = base.as_ref()
        {
            let mut meta_lines = Vec::new();
            i += 1;
            while i < raw.len()
                && raw[i].starts_with("# ")
                && raw[i] != "# redacted-secret"
                && raw[i] != "# end"
            {
                meta_lines.push(raw[i].to_owned());
                i += 1;
            }
            let expected = (end.saturating_sub(start) + 1) as usize;
            let body_start = i;
            while i < raw.len()
                && (i - body_start) < expected
                && raw[i] != "# end"
                && !raw[i].starts_with("## ")
            {
                i += 1;
            }
            let block: Vec<String> = raw[body_start..i].iter().map(|s| (*s).to_owned()).collect();
            let clean_body = block.len() == expected
                && !block.is_empty()
                && !block.iter().any(|l| {
                    l == REDACTED || l == "# redacted-secret" || l.contains("lines omitted (")
                });
            if clean_body
                && let Some((sha, verified_edit)) =
                    check_and_record(ledger, &b.join(rel), start, end, true)
            {
                if verified_edit {
                    out.push(verified_edit_slice_line(target, start, end, &sha));
                } else {
                    out.push(line.to_owned());
                    out.extend(meta_lines);
                    out.push(block[0].clone());
                    out.push(stub_line(start + 1, end, &sha));
                }
            } else {
                out.push(line.to_owned());
                out.extend(meta_lines);
                out.extend(block);
            }
        } else if let Some(rel) = parse_toon_file_header(line)
            && let Some(b) = base.as_ref()
        {
            out.push(line.to_owned());
            i += 1;
            let start = i;
            while i < raw.len() && split_agent_line(raw[i]).is_some() {
                i += 1;
            }
            let block: Vec<String> = raw[start..i].iter().map(|s| (*s).to_owned()).collect();
            out.extend(dedup_agent_line_slice(
                ledger,
                &resolve_rel(b, rel, &prefixes),
                &block,
            ));
        } else {
            out.push(line.to_owned());
            i += 1;
        }
    }
    let mut joined = out.join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn dedup_object_array(
    ledger: &mut Ledger,
    base: &Path,
    arr: &mut [Value],
    path_k: &str,
    lines_k: &str,
) {
    for item in arr {
        let Some(rel) = item[path_k].as_str().map(str::to_owned) else {
            continue;
        };
        if let Some(lines) = item[lines_k].as_array() {
            let ls: Vec<String> = lines
                .iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect();
            item[lines_k] = Value::Array(
                dedup_agent_line_slice(ledger, &base.join(rel), &ls)
                    .into_iter()
                    .map(Value::from)
                    .collect(),
            );
        }
    }
}

fn dedup_json_value(ledger: &mut Ledger, v: &mut Value) {
    let Some(base) = v["b"]
        .as_str()
        .or_else(|| v["base"].as_str())
        .map(PathBuf::from)
    else {
        return;
    };
    let prefixes: HashMap<String, String> = v
        .get("p")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_owned())))
                .collect()
        })
        .unwrap_or_default();
    if let Some(arr) = v.get_mut("f").and_then(Value::as_array_mut) {
        for item in arr {
            if let Some(parts) = item.as_array_mut().filter(|p| p.len() == 3)
                && let Some(rel) = parts[0].as_str().map(str::to_owned)
                && let Some(lines) = parts[2].as_array()
            {
                let ls: Vec<String> = lines
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect();
                parts[2] = Value::Array(
                    dedup_agent_line_slice(ledger, &resolve_rel(&base, &rel, &prefixes), &ls)
                        .into_iter()
                        .map(Value::from)
                        .collect(),
                );
            }
        }
    }
    if let Some(arr) = v.get_mut("slices").and_then(Value::as_array_mut) {
        for item in arr {
            if item["redacted"] == true || item["folded"].as_u64().unwrap_or(0) > 0 {
                continue;
            }
            if let (Some(rel), Some(start), Some(end), Some(text)) = (
                item["p"].as_str(),
                item["s"].as_u64(),
                item["e"].as_u64(),
                item["text"].as_str(),
            ) {
                let ls: Vec<&str> = text.lines().collect();
                if !ls.is_empty()
                    && let Some((sha, verified_edit)) =
                        check_and_record(ledger, &base.join(rel), start, end, true)
                {
                    if verified_edit {
                        item["text"] = verified_edit_slice_line(rel, start, end, &sha).into();
                    } else {
                        item["text"] =
                            format!("{}\n{}", ls[0], stub_line(start + 1, end, &sha)).into();
                    }
                }
            }
        }
    }
    if let Some(arr) = v
        .get_mut("def")
        .and_then(|d| d.get_mut("items"))
        .and_then(Value::as_array_mut)
    {
        dedup_object_array(ledger, &base, arr, "path", "lines");
    }
    if let Some(arr) = v.get_mut("files").and_then(Value::as_array_mut) {
        dedup_object_array(ledger, &base, arr, "path", "lines");
    }
}

/// Applies intra-session deduplication to rendered agent output (`grep`, `slice`, `blast`, `pack`).
pub fn apply(policy: DedupPolicy, bytes: Vec<u8>) -> Vec<u8> {
    if !is_active(policy) || bytes.is_empty() {
        return bytes;
    }
    let Some(sid) = active_session_id() else {
        return bytes;
    };
    let path = ledger_path(&sid);
    let mut ledger = load_ledger(&path);
    ledger.op_seq += 1;
    let text = String::from_utf8_lossy(&bytes);
    let out = if text.trim_start().starts_with('{') {
        let mut lines_out = Vec::new();
        for line in text.lines() {
            if line.trim_start().starts_with('{')
                && let Ok(mut v) = serde_json::from_str::<Value>(line)
            {
                dedup_json_value(&mut ledger, &mut v);
                lines_out.push(serde_json::to_string(&v).unwrap_or_else(|_| line.to_owned()));
            } else {
                lines_out.push(line.to_owned());
            }
        }
        let mut j = lines_out.join("\n");
        if text.ends_with('\n') {
            j.push('\n');
        }
        j.into_bytes()
    } else {
        dedup_toon(&mut ledger, &text).into_bytes()
    };
    save_ledger(&path, &mut ledger);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_invalidates_on_edit_and_respects_ttl() {
        let dir = env::temp_dir().join(format!("hd-dedup-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.rs");
        fs::write(&file, "a\nb\nc\nd\ne\nf\ng\n").unwrap();

        let mut ledger = Ledger {
            op_seq: 1,
            entries: Vec::new(),
        };
        assert!(check_and_record(&mut ledger, &file, 1, 7, false).is_none());
        ledger.op_seq = 2;
        assert!(check_and_record(&mut ledger, &file, 1, 7, false).is_some());

        fs::write(&file, "a\nb\nc\nd\ne\nf\nX\n").unwrap();
        ledger.op_seq = 3;
        assert!(check_and_record(&mut ledger, &file, 1, 7, false).is_none());

        ledger.op_seq = 3 + TTL_OPS + 1;
        assert!(check_and_record(&mut ledger, &file, 1, 7, false).is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
