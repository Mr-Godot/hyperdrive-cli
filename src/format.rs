use serde_json::{Value, json};
use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut unit = 0;
    while val >= 1024.0 && unit + 1 < UNITS.len() {
        val /= 1024.0;
        unit += 1;
    }
    format!("{val:.1} {}", UNITS[unit])
}

/// Formats an integer with ASCII thousands separators (`1416933` -> `"1,416,933"`).
pub fn format_commas(n: u64) -> String {
    let s = n.to_string();
    let len = s.len();
    if len <= 3 {
        return s;
    }
    let mut out = String::with_capacity(len + (len - 1) / 3);
    for (idx, b) in s.bytes().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

/// Formats elapsed microseconds cleanly (`0.24 ms`, `14.2 ms`, `1.24 s`).
pub fn format_elapsed_us(us: u64) -> String {
    if us < 9_995 {
        format!("{:.2} ms", us as f64 / 1_000.0)
    } else if us < 999_950 {
        format!("{:.1} ms", us as f64 / 1_000.0)
    } else {
        format!("{:.2} s", us as f64 / 1_000_000.0)
    }
}

/// Unit label for the searched-item slot of the interactive TTY summary footer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchedUnit {
    Files,
    Folders,
    Entries,
}

impl SearchedUnit {
    fn label(self, count: u64) -> &'static str {
        match (self, count == 1) {
            (Self::Files, true) => "file",
            (Self::Files, false) => "files",
            (Self::Folders, true) => "folder",
            (Self::Folders, false) => "folders",
            (Self::Entries, true) => "entry",
            (Self::Entries, false) => "entries",
        }
    }
}

/// Result-count clause for the interactive TTY summary footer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultSummary {
    Exact(u64),
    ShowingOf { shown: u64, total: u64 },
    ShowingFirstMore { shown: u64 },
}

/// Formats the interactive human TTY result and speed footer:
/// `(N results, X <unit> searched, time)` or truncation variants when more results exist.
pub fn format_tty_footer(
    results: ResultSummary,
    searched: Option<u64>,
    unit: SearchedUnit,
    took_us: u64,
) -> String {
    let result_part = match results {
        ResultSummary::Exact(1) => "1 result".to_owned(),
        ResultSummary::Exact(n) => format!("{} results", format_commas(n)),
        ResultSummary::ShowingOf { shown, total } => {
            let noun = if total == 1 { "result" } else { "results" };
            format!(
                "showing {} of {} {noun}",
                format_commas(shown),
                format_commas(total)
            )
        }
        ResultSummary::ShowingFirstMore { shown: 0 } => "0 results, more available".to_owned(),
        ResultSummary::ShowingFirstMore { shown: 1 } => {
            "showing first 1 result, more available".to_owned()
        }
        ResultSummary::ShowingFirstMore { shown } => {
            format!(
                "showing first {} results, more available",
                format_commas(shown)
            )
        }
    };
    let elapsed = format_elapsed_us(took_us);
    match searched {
        Some(count) => format!(
            "({result_part}, {} {} searched, {elapsed})",
            format_commas(count),
            unit.label(count)
        ),
        None => format!("({result_part}, {elapsed})"),
    }
}

/// Whether ANSI dim styling should be applied to the interactive TTY footer.
/// Respects `--color=never` and the standard `NO_COLOR` environment variable.
pub fn tty_color_enabled(color_never: bool) -> bool {
    tty_color_enabled_with(color_never, std::env::var_os("NO_COLOR").as_deref())
}

pub(crate) fn tty_color_enabled_with(
    color_never: bool,
    no_color: Option<&std::ffi::OsStr>,
) -> bool {
    if color_never {
        return false;
    }
    no_color.is_none_or(std::ffi::OsStr::is_empty)
}

/// Writes the interactive TTY summary footer to `out`, dimmed with ANSI SGR 2 when `use_color`.
pub fn write_tty_footer(out: &mut impl Write, footer: &str, use_color: bool) -> io::Result<()> {
    if use_color {
        writeln!(out, "\x1b[2m{footer}\x1b[0m")?;
    } else {
        writeln!(out, "{footer}")?;
    }
    out.flush()
}

/// Derives `ResultSummary` for a `find` or `recent` reply.
pub fn find_result_summary(reply: &Value, shown_hits: u64, shown_deleted: u64) -> ResultSummary {
    let shown = shown_hits.saturating_add(shown_deleted);
    let truncated = reply["truncated"].as_bool().unwrap_or(false);
    let total = reply["total"].as_u64();
    let is_lower_bound = reply["total_is_lower_bound"].as_bool().unwrap_or(false);
    if !truncated {
        ResultSummary::Exact(shown)
    } else if let Some(total_hits) = total
        && !is_lower_bound
        && total_hits > shown_hits
    {
        ResultSummary::ShowingOf {
            shown,
            total: total_hits.saturating_add(shown_deleted),
        }
    } else {
        ResultSummary::ShowingFirstMore { shown }
    }
}

/// Running interactive TTY footer totals for `hyp g` across scopes.
pub struct GrepTtySummary {
    shown_matches: u64,
    total_matches: u64,
    scope_files: u64,
    has_scope_files: bool,
    took_us: u64,
    truncated: bool,
    all_scan_complete: bool,
}

impl GrepTtySummary {
    pub fn new() -> Self {
        Self {
            shown_matches: 0,
            total_matches: 0,
            scope_files: 0,
            has_scope_files: false,
            took_us: 0,
            truncated: false,
            all_scan_complete: true,
        }
    }

    pub fn add(&mut self, reply: &Value) {
        let shown_in_reply: u64 = reply["files"].as_array().map_or(0, |files| {
            files
                .iter()
                .map(|f| f["matches"].as_array().map_or(0, Vec::len) as u64)
                .sum()
        });
        let reply_total = reply["total_matches"].as_u64().unwrap_or(shown_in_reply);
        let reply_truncated =
            reply["truncated"].as_bool().unwrap_or(false) || reply_total > shown_in_reply;
        let reply_complete = reply["scan_complete"].as_bool().unwrap_or(true);

        self.shown_matches = self.shown_matches.saturating_add(shown_in_reply);
        self.total_matches = self.total_matches.saturating_add(reply_total);
        self.truncated |= reply_truncated;
        self.all_scan_complete &= reply_complete;
        self.took_us = self
            .took_us
            .saturating_add(reply["took_us"].as_u64().unwrap_or(0));

        let scope_files = reply["scope_files"].as_u64().or_else(|| {
            let scanned = reply["scanned"].as_u64();
            let candidates = reply["candidates"].as_u64();
            let pruned = reply["trigram_pruned"].as_u64().unwrap_or(0);
            if scanned.is_some() || candidates.is_some() || pruned > 0 {
                Some(
                    candidates
                        .unwrap_or(0)
                        .max(scanned.unwrap_or(0))
                        .saturating_add(pruned),
                )
            } else {
                None
            }
        });
        if let Some(files) = scope_files {
            self.scope_files = self.scope_files.saturating_add(files);
            self.has_scope_files = true;
        }
    }

    pub fn format_footer(&self, fallback_us: u64) -> String {
        let summary = if !self.truncated {
            ResultSummary::Exact(self.shown_matches)
        } else if self.all_scan_complete && self.total_matches > self.shown_matches {
            ResultSummary::ShowingOf {
                shown: self.shown_matches,
                total: self.total_matches,
            }
        } else {
            ResultSummary::ShowingFirstMore {
                shown: self.shown_matches,
            }
        };
        let searched = self.has_scope_files.then_some(self.scope_files);
        let took_us = if self.took_us > 0 {
            self.took_us
        } else {
            fallback_us
        };
        format_tty_footer(summary, searched, SearchedUnit::Files, took_us)
    }
}

impl Default for GrepTtySummary {
    fn default() -> Self {
        Self::new()
    }
}

/// Formats the interactive TTY summary footer for `hyp sizes`.
pub fn format_sizes_tty_footer(
    replies: &[Value],
    subdirs: Option<&SizesSubdirBreakdown>,
    fallback_us: u64,
) -> String {
    let mut primary_ok = 0u64;
    let mut entries_searched = 0u64;
    let mut reply_us = 0u64;
    for r in replies {
        reply_us = reply_us.saturating_add(r["took_us"].as_u64().unwrap_or(0));
        for f in r["folders"].as_array().into_iter().flatten() {
            if f.get("error").is_none() {
                primary_ok = primary_ok.saturating_add(1);
                let files = f["files"].as_u64().unwrap_or(0);
                let dirs = f["folders"].as_u64().unwrap_or(0);
                entries_searched = entries_searched.saturating_add(files).saturating_add(dirs);
            }
        }
    }
    let subdirs_active = subdirs.filter(|s| !s.folders.is_empty());
    let summary = match subdirs_active {
        Some(bd) => {
            let shown = primary_ok.saturating_add(bd.folders.len() as u64);
            if bd.total_subdirs > bd.folders.len() {
                ResultSummary::ShowingOf {
                    shown,
                    total: primary_ok.saturating_add(bd.total_subdirs as u64),
                }
            } else {
                ResultSummary::Exact(shown)
            }
        }
        None => ResultSummary::Exact(primary_ok),
    };
    let took_us = if reply_us > 0 { reply_us } else { fallback_us };
    format_tty_footer(
        summary,
        Some(entries_searched),
        SearchedUnit::Entries,
        took_us,
    )
}

pub fn format_relative_age(mtime: Option<i64>, now: i64) -> String {
    let Some(ts) = mtime else {
        return "-".into();
    };
    let delta = (now - ts).max(0);
    if delta < 60 {
        format!("{delta}s")
    } else if delta < 3600 {
        format!("{}m", delta / 60)
    } else if delta < 86_400 {
        format!("{}h", delta / 3600)
    } else if delta < 86_400 * 365 {
        format!("{}d", delta / 86_400)
    } else {
        format!("{}y", delta / (86_400 * 365))
    }
}

pub fn parse_duration_secs(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty duration".into());
    }
    if let Ok(secs) = s.parse::<u64>() {
        return Ok(secs);
    }
    let (num_part, mult) = if let Some(n) = s.strip_suffix("ms") {
        let ms: u64 = n
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration: {raw}"))?;
        return Ok(ms.div_ceil(1000));
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1u64)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3600)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 86_400)
    } else if let Some(n) = s.strip_suffix('w') {
        (n, 86_400 * 7)
    } else {
        return Err(format!(
            "invalid duration: {raw} (expected e.g. 300, 30s, 5m, 1h, 2d)"
        ));
    };
    let n: u64 = num_part
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration: {raw}"))?;
    n.checked_mul(mult)
        .ok_or_else(|| format!("duration overflow: {raw}"))
}

pub fn parse_size_bytes(raw: &str) -> Result<u64, String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("empty size".into());
    }
    if let Ok(b) = s.parse::<u64>() {
        return Ok(b);
    }
    let suffixes: [(&str, u64); 9] = [
        ("tib", 1u64 << 40),
        ("tb", 1_000_000_000_000),
        ("t", 1u64 << 40),
        ("gib", 1u64 << 30),
        ("gb", 1_000_000_000),
        ("g", 1u64 << 30),
        ("mib", 1u64 << 20),
        ("mb", 1_000_000),
        ("m", 1u64 << 20),
    ];
    for (suf, mult) in suffixes {
        if let Some(num) = s.strip_suffix(suf) {
            let v: u64 = num
                .trim()
                .parse()
                .map_err(|_| format!("invalid size: {raw}"))?;
            return v
                .checked_mul(mult)
                .ok_or_else(|| format!("size overflow: {raw}"));
        }
    }
    for (suf, mult) in [
        ("kib", 1024u64),
        ("kb", 1000u64),
        ("k", 1024u64),
        ("b", 1u64),
    ] {
        if let Some(num) = s.strip_suffix(suf) {
            let v: u64 = num
                .trim()
                .parse()
                .map_err(|_| format!("invalid size: {raw}"))?;
            return v
                .checked_mul(mult)
                .ok_or_else(|| format!("size overflow: {raw}"));
        }
    }
    Err(format!("invalid size: {raw}"))
}

pub fn hit_display_path(hit: &Value) -> String {
    if let Some(p) = hit["path"].as_str() {
        crate::client::strip_verbatim_prefix(std::path::PathBuf::from(p))
            .to_string_lossy()
            .into_owned()
    } else if let Some(h) = hit["path_hex"].as_str() {
        format!("hex:{h}")
    } else {
        String::new()
    }
}

pub fn write_find_output(
    out: &mut impl Write,
    reply: &Value,
    json_mode: bool,
    dmenu: bool,
    print0: bool,
    long_mode: bool,
) -> io::Result<()> {
    let sep = if print0 { b'\0' } else { b'\n' };
    let now = now_unix();
    if json_mode {
        let hits_raw = reply["hits"].as_array().cloned().unwrap_or_default();
        let compact_hits: Vec<Value> = hits_raw
            .iter()
            .map(|h| {
                let mtime = h["mtime"].as_i64();
                let mut entry = json!({
                    "path": hit_display_path(h),
                    "kind": h["kind"],
                    "size": h["size"].as_u64().unwrap_or(0),
                    "age": format_relative_age(mtime, now),
                });
                if let Some(ts) = mtime {
                    entry["mtime"] = ts.into();
                }
                if h["hidden"] == true {
                    entry["hidden"] = true.into();
                }
                entry
            })
            .collect();
        let truncated = reply["truncated"].as_bool().unwrap_or(false);
        let mut payload = json!({
            "ok": true,
            "took_us": reply["took_us"].as_u64().unwrap_or(0),
            "root": reply["root"],
            "coverage": reply["coverage"],
            "returned": compact_hits.len(),
            "truncated": truncated,
            "hits": compact_hits,
        });
        if let Some(searched) = reply["searched"].as_u64() {
            payload["searched"] = searched.into();
        }
        if let Some(reason) = reply["coverage_reason"].as_str()
            && !reason.is_empty()
        {
            payload["coverage_reason"] = reason.into();
        }
        if let Some(hm) = reply.get("directory_heatmap")
            && (truncated || hm.as_array().is_some_and(|a| !a.is_empty()))
        {
            payload["directory_heatmap"] = hm.clone();
        }
        if let Some(next) = reply["next_offset"].as_u64() {
            payload["next_offset"] = next.into();
        }
        serde_json::to_writer(&mut *out, &payload)?;
        out.write_all(b"\n")?;
        return out.flush();
    }

    if let Some(hits) = reply["hits"].as_array() {
        for hit in hits {
            let path = hit_display_path(hit);
            if dmenu || !long_mode {
                out.write_all(path.as_bytes())?;
                out.write_all(&[sep])?;
            } else {
                let kind = match hit["kind"].as_str().unwrap_or("file") {
                    "dir" => "d",
                    "link" => "l",
                    _ => "f",
                };
                let size = format_bytes(hit["size"].as_u64().unwrap_or(0));
                let age = format_relative_age(hit["mtime"].as_i64(), now);
                writeln!(out, "{kind}  {size:>9}  {age:>4}  {path}")?;
            }
        }
    }
    out.flush()
}

/// Sorted non-artifact top-subdirectory breakdown attached to `hyp sizes` when auto-depth or
/// explicit `-d <N>` is active.
#[derive(Debug, Clone)]
pub struct SizesSubdirBreakdown {
    pub depth: usize,
    pub total_subdirs: usize,
    pub folders: Vec<Value>,
}

/// Computes exact `(excluded_files, excluded_bytes)` reconciling the queried parent folder totals
/// in `replies` against the complete non-artifact subdirectory breakdown `bd` (`EXP-W24-4`).
///
/// Returns `Some((files, bytes))` only when every discovered subdir is shown (`folders.len() ==
/// total_subdirs`), all parent rows succeeded without overlap, every subdir sits strictly under a
/// queried parent, and parent totals exceed subdir sums. Guarantees `sum(top_subdirs) + excluded
/// == parent` with zero extra IPC or filesystem syscalls.
pub(crate) fn compute_subdirs_excluded(
    replies: &[Value],
    bd: &SizesSubdirBreakdown,
) -> Option<(u64, u64)> {
    if bd.folders.is_empty() || bd.folders.len() != bd.total_subdirs {
        return None;
    }
    let mut parents: Vec<(String, u64, u64)> = Vec::new();
    for r in replies {
        for entry in r["folders"].as_array().into_iter().flatten() {
            if entry.get("error").is_some() {
                return None;
            }
            let raw = entry["path"].as_str()?;
            let clean = raw.trim_end_matches(['/', '\\']).to_owned();
            if clean.is_empty() {
                return None;
            }
            let bytes = entry["bytes"].as_u64()?;
            let files = entry["files"].as_u64()?;
            parents.push((clean, files, bytes));
        }
    }
    if parents.is_empty() {
        return None;
    }
    let parent_refs: Vec<&str> = parents.iter().map(|(p, _, _)| p.as_str()).collect();
    let sep = path_sep(&parent_refs);
    for (i, a) in parent_refs.iter().enumerate() {
        for (j, b) in parent_refs.iter().enumerate() {
            if i != j && under(a, b, sep) {
                return None;
            }
        }
    }

    let mut sub_files = 0u64;
    let mut sub_bytes = 0u64;
    for entry in &bd.folders {
        if entry.get("error").is_some() {
            return None;
        }
        let raw = entry["path"].as_str()?.trim_end_matches(['/', '\\']);
        if !parent_refs.iter().any(|p| raw != *p && under(raw, p, sep)) {
            return None;
        }
        sub_bytes = sub_bytes.checked_add(entry["bytes"].as_u64()?)?;
        sub_files = sub_files.checked_add(entry["files"].as_u64()?)?;
    }

    let mut parent_files = 0u64;
    let mut parent_bytes = 0u64;
    for (_, f, b) in &parents {
        parent_files = parent_files.checked_add(*f)?;
        parent_bytes = parent_bytes.checked_add(*b)?;
    }
    if parent_files < sub_files || parent_bytes < sub_bytes {
        return None;
    }
    let diff_files = parent_files - sub_files;
    let diff_bytes = parent_bytes - sub_bytes;
    (diff_files > 0 || diff_bytes > 0).then_some((diff_files, diff_bytes))
}

pub fn write_sizes_output_with_subdirs(
    out: &mut impl Write,
    replies: &[Value],
    json_mode: bool,
    subdirs: Option<&SizesSubdirBreakdown>,
) -> io::Result<()> {
    let subdirs = subdirs.filter(|s| !s.folders.is_empty());
    if json_mode {
        let mut all_folders = Vec::new();
        let mut total_us = 0u64;
        let mut cov = "complete";
        for r in replies {
            total_us += r["took_us"].as_u64().unwrap_or(0);
            if let Some(c) = r["coverage"].as_str()
                && c != "complete"
            {
                cov = c;
            }
            if let Some(folders) = r["folders"].as_array() {
                for f in folders {
                    let mut item = f.clone();
                    if let Some(b) = f["bytes"].as_u64() {
                        item["human_size"] = format_bytes(b).into();
                    }
                    all_folders.push(item);
                }
            }
        }
        let mut out_val = json!({
            "ok": true,
            "took_us": total_us,
            "coverage": cov,
            "folders": all_folders,
        });
        if let Some(bd) = subdirs {
            let sub_items: Vec<Value> = bd
                .folders
                .iter()
                .map(|f| {
                    let mut item = f.clone();
                    if let Some(b) = f["bytes"].as_u64() {
                        item["human_size"] = format_bytes(b).into();
                    }
                    item
                })
                .collect();
            out_val["top_subdirs_depth"] = (bd.depth as u64).into();
            out_val["top_subdirs_total"] = (bd.total_subdirs as u64).into();
            if let Some((ex_files, ex_bytes)) = compute_subdirs_excluded(replies, bd) {
                out_val["top_subdirs_excluded_files"] = ex_files.into();
                out_val["top_subdirs_excluded_bytes"] = ex_bytes.into();
            }
            out_val["top_subdirs"] = sub_items.into();
        }
        serde_json::to_writer(&mut *out, &out_val)?;
        out.write_all(b"\n")?;
        return out.flush();
    }

    for r in replies {
        if let Some(folders) = r["folders"].as_array() {
            for f in folders {
                let path = f["path"].as_str().unwrap_or("");
                if let Some(err) = f["error"].as_str() {
                    writeln!(out, "{:>10}  {:>10}  {:>9}  {path} ({err})", "-", "-", "-")?;
                } else {
                    let bytes = f["bytes"].as_u64().unwrap_or(0);
                    let files = f["files"].as_u64().unwrap_or(0);
                    let dirs = f["folders"].as_u64().unwrap_or(0);
                    writeln!(
                        out,
                        "{:>10}  {:>8} f  {:>7} d  {path}",
                        format_bytes(bytes),
                        files,
                        dirs
                    )?;
                }
            }
        }
    }
    if let Some(bd) = subdirs {
        let art_tag = match compute_subdirs_excluded(replies, bd) {
            Some((ef, eb)) => format!("artifacts=out(excluded={ef}f,{eb}B)"),
            None => "artifacts=out".to_owned(),
        };
        writeln!(
            out,
            "# top_subdirs depth={} {art_tag} shown={}/{}",
            bd.depth,
            bd.folders.len(),
            bd.total_subdirs
        )?;
        for f in &bd.folders {
            let path = f["path"].as_str().unwrap_or("");
            let bytes = f["bytes"].as_u64().unwrap_or(0);
            let files = f["files"].as_u64().unwrap_or(0);
            let dirs = f["folders"].as_u64().unwrap_or(0);
            writeln!(
                out,
                "{:>10}  {:>8} f  {:>7} d  {path}",
                format_bytes(bytes),
                files,
                dirs
            )?;
        }
    }
    out.flush()
}

/// `sizes -b`: `<bytes>\t<path>` per folder, exactly like `du -sb`. A folder the helper could
/// not size goes to stderr; returns whether any did.
#[cfg(test)]
pub fn write_sizes_bytes(out: &mut impl Write, replies: &[Value], prog: &str) -> io::Result<bool> {
    write_sizes_bytes_with_subdirs(out, replies, prog, None)
}

pub fn write_sizes_bytes_with_subdirs(
    out: &mut impl Write,
    replies: &[Value],
    prog: &str,
    subdirs: Option<&SizesSubdirBreakdown>,
) -> io::Result<bool> {
    let mut failed = false;
    for r in replies {
        for f in r["folders"].as_array().into_iter().flatten() {
            let path = agent_clean(f["path"].as_str().unwrap_or(""));
            if let Some(err) = f["error"].as_str() {
                eprintln!("{prog}: sizes: {path}: {err}");
                failed = true;
            } else {
                writeln!(out, "{}\t{path}", f["bytes"].as_u64().unwrap_or(0))?;
            }
        }
    }
    if let Some(bd) = subdirs {
        for f in &bd.folders {
            let path = agent_clean(f["path"].as_str().unwrap_or(""));
            writeln!(out, "{}\t{path}", f["bytes"].as_u64().unwrap_or(0))?;
        }
    }
    out.flush()?;
    Ok(failed)
}

pub fn write_recent_output(out: &mut impl Write, reply: &Value, json_mode: bool) -> io::Result<()> {
    let now = now_unix();
    if json_mode {
        let hits = reply["hits"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|h| {
                let mtime = h["mtime"].as_i64();
                json!({
                    "path": hit_display_path(&h),
                    "kind": h["kind"],
                    "size": h["size"].as_u64().unwrap_or(0),
                    "mtime": mtime,
                    "age": format_relative_age(mtime, now),
                })
            })
            .collect::<Vec<_>>();
        let deleted = reply["deleted"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|d| {
                let ts = d["deleted_at"].as_i64();
                json!({
                    "path": hit_display_path(&d),
                    "deleted_at": ts,
                    "age": format_relative_age(ts, now),
                })
            })
            .collect::<Vec<_>>();
        let payload = json!({
            "ok": true,
            "took_us": reply["took_us"].as_u64().unwrap_or(0),
            "root": reply["root"],
            "coverage": reply["coverage"],
            "since_unix": reply["since_unix"],
            "truncated": reply["truncated"].as_bool().unwrap_or(false),
            "modified": hits,
            "deleted": deleted,
        });
        serde_json::to_writer(&mut *out, &payload)?;
        out.write_all(b"\n")?;
        return out.flush();
    }

    if let Some(hits) = reply["hits"].as_array() {
        for h in hits {
            let kind = match h["kind"].as_str().unwrap_or("file") {
                "dir" => "M dir ",
                "link" => "M link",
                _ => "M file",
            };
            let size = format_bytes(h["size"].as_u64().unwrap_or(0));
            let age = format_relative_age(h["mtime"].as_i64(), now);
            let path = hit_display_path(h);
            writeln!(out, "{kind}  {size:>9}  {age:>4} ago  {path}")?;
        }
    }
    if let Some(deleted) = reply["deleted"].as_array() {
        for d in deleted {
            let age = format_relative_age(d["deleted_at"].as_i64(), now);
            let path = hit_display_path(d);
            writeln!(out, "D gone  {:>9}  {age:>4} ago  {path}", "-")?;
        }
    }
    out.flush()
}

// ---- Compact `--agent` output (token-minimal, lossless: path = b + "/" + rel) ----

/// Escapes control characters so a hostile name cannot inject lines, tabs or terminal codes.
pub fn agent_clean(raw: &str) -> String {
    if !raw.chars().any(|c| c.is_control()) {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len() + 8);
    for c in raw.chars() {
        if c.is_control() {
            out.push_str(&format!("\\x{:02x}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

pub fn compact_size(bytes: u64) -> String {
    if bytes < 1024 {
        return bytes.to_string();
    }
    let mut val = bytes as f64;
    let mut unit = 0;
    const UNITS: [&str; 4] = ["K", "M", "G", "T"];
    while val >= 1024.0 && unit < UNITS.len() {
        val /= 1024.0;
        unit += 1;
    }
    let u = UNITS[unit - 1];
    if val >= 10.0 {
        format!("{:.0}{u}", val)
    } else {
        let s = format!("{val:.1}");
        format!("{}{u}", s.strip_suffix(".0").unwrap_or(&s))
    }
}

fn path_sep(paths: &[&str]) -> char {
    if paths.iter().any(|p| p.contains('\\') && !p.contains('/')) {
        '\\'
    } else {
        '/'
    }
}

fn under(path: &str, base: &str, sep: char) -> bool {
    path == base || path.strip_prefix(base).is_some_and(|r| r.starts_with(sep))
}

fn common_dir_prefix(paths: &[&str]) -> String {
    let Some(first) = paths.first() else {
        return String::new();
    };
    let sep = path_sep(paths);
    let mut parts: Vec<&str> = first.split(sep).collect();
    parts.pop(); // directory part of the first path
    for p in &paths[1..] {
        let other: Vec<&str> = p.split(sep).collect();
        let n = parts
            .iter()
            .zip(other.iter().take(other.len().saturating_sub(1)))
            .take_while(|(a, b)| a == b)
            .count();
        parts.truncate(n);
    }
    let sep_str = if sep == '\\' { "\\" } else { "/" };
    parts.join(sep_str)
}

/// Picks the deepest shared base: the longest common directory of all paths
/// (`dirs` are folders that must stay under the base too, e.g. heatmap rows).
/// Falls back to `scope`, then `root`, when there are no paths.
/// Returns "" when no useful base exists (paths stay absolute).
pub fn pick_base(paths: &[&str], dirs: &[&str], scope: Option<&str>, root: Option<&str>) -> String {
    if paths.is_empty() && dirs.is_empty() {
        for cand in [scope, root].into_iter().flatten() {
            let cand = cand.trim_end_matches(['/', '\\']);
            if !cand.is_empty() {
                return cand.to_owned();
            }
        }
        return String::new();
    }
    let sep = if paths
        .iter()
        .chain(dirs.iter())
        .any(|p| p.contains('\\') && !p.contains('/'))
    {
        '\\'
    } else {
        '/'
    };
    let dir_children: Vec<String> = dirs
        .iter()
        .map(|d| format!("{}{sep}_", d.trim_end_matches(['/', '\\'])))
        .collect();
    let all: Vec<&str> = paths
        .iter()
        .copied()
        .chain(dir_children.iter().map(String::as_str))
        .collect();
    let base = common_dir_prefix(&all);
    debug_assert!(all.iter().all(|p| base.is_empty() || under(p, &base, sep)));
    base
}

pub(crate) fn rel_to<'a>(path: &'a str, base: &str) -> &'a str {
    if base.is_empty() {
        return path;
    }
    if path == base {
        return "";
    }
    match path.strip_prefix(base) {
        Some(r) if r.starts_with('/') || r.starts_with('\\') => &r[1..],
        _ => path,
    }
}

fn kind_suffix(kind: &str) -> &'static str {
    match kind {
        "dir" => "/",
        "link" => "@",
        _ => "",
    }
}

fn compact_hit(h: &Value, base: &str, now: i64) -> String {
    let path = agent_clean(&hit_display_path(h));
    let kind = h["kind"].as_str().unwrap_or("file");
    let size = if kind == "dir" {
        String::new()
    } else {
        compact_size(h["size"].as_u64().unwrap_or(0))
    };
    format!(
        "{}{}\t{}\t{}",
        rel_to(&path, base),
        kind_suffix(kind),
        size,
        format_relative_age(h["mtime"].as_i64(), now)
    )
}

fn put_cov(payload: &mut Value, reply: &Value) {
    if let Some(c) = reply["coverage"].as_str()
        && c != "complete"
    {
        payload["cov"] = c.into();
    }
}

pub fn agent_find_payload(reply: &Value, scope: Option<&str>, now: i64) -> Value {
    let hits = reply["hits"].as_array().cloned().unwrap_or_default();
    let truncated = reply["truncated"].as_bool().unwrap_or(false);
    let hm_raw: Vec<(String, u64)> = if truncated {
        reply["directory_heatmap"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|e| {
                        (
                            agent_clean(&hit_display_path(e)),
                            e["hits"].as_u64().unwrap_or(0),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let cleaned: Vec<String> = hits
        .iter()
        .map(|h| agent_clean(&hit_display_path(h)))
        .collect();
    let refs: Vec<&str> = cleaned.iter().map(String::as_str).collect();
    let hm_refs: Vec<&str> = hm_raw.iter().map(|(p, _)| p.as_str()).collect();
    let base = pick_base(
        &refs,
        &hm_refs,
        scope.map(agent_clean).as_deref(),
        reply["root"].as_str(),
    );
    let mut payload = json!({});
    if !base.is_empty() {
        payload["b"] = base.clone().into();
    }
    if truncated {
        payload["trunc"] = true.into();
    }
    put_cov(&mut payload, reply);
    payload["us"] = reply["took_us"].as_u64().unwrap_or(0).into();
    payload["h"] = hits
        .iter()
        .map(|h| Value::from(compact_hit(h, &base, now)))
        .collect::<Vec<_>>()
        .into();
    if !hm_raw.is_empty() {
        payload["hm"] = hm_raw
            .iter()
            .map(|(p, n)| json!([rel_to(p, &base), n]))
            .collect::<Vec<_>>()
            .into();
    }
    if let Some(next) = reply["next_offset"].as_u64() {
        payload["next"] = next.into();
    }
    payload
}

pub fn write_agent_find(
    out: &mut impl Write,
    reply: &Value,
    scope: Option<&str>,
) -> io::Result<()> {
    serde_json::to_writer(&mut *out, &agent_find_payload(reply, scope, now_unix()))?;
    out.write_all(b"\n")?;
    out.flush()
}

pub fn agent_recent_payload(reply: &Value, scope: Option<&str>, now: i64) -> Value {
    let hits = reply["hits"].as_array().cloned().unwrap_or_default();
    let deleted = reply["deleted"].as_array().cloned().unwrap_or_default();
    let mut all: Vec<String> = hits
        .iter()
        .map(|h| agent_clean(&hit_display_path(h)))
        .collect();
    all.extend(deleted.iter().map(|d| agent_clean(&hit_display_path(d))));
    let refs: Vec<&str> = all.iter().map(String::as_str).collect();
    let base = pick_base(
        &refs,
        &[],
        scope.map(agent_clean).as_deref(),
        reply["root"].as_str(),
    );
    let mut payload = json!({});
    if !base.is_empty() {
        payload["b"] = base.clone().into();
    }
    if reply["truncated"].as_bool().unwrap_or(false) {
        payload["trunc"] = true.into();
    }
    put_cov(&mut payload, reply);
    payload["us"] = reply["took_us"].as_u64().unwrap_or(0).into();
    payload["m"] = hits
        .iter()
        .map(|h| Value::from(compact_hit(h, &base, now)))
        .collect::<Vec<_>>()
        .into();
    if !deleted.is_empty() {
        payload["d"] = deleted
            .iter()
            .map(|d| {
                let p = agent_clean(&hit_display_path(d));
                Value::from(format!(
                    "{}\t{}",
                    rel_to(&p, &base),
                    format_relative_age(d["deleted_at"].as_i64(), now)
                ))
            })
            .collect::<Vec<_>>()
            .into();
    }
    payload
}

pub fn write_agent_recent(
    out: &mut impl Write,
    reply: &Value,
    scope: Option<&str>,
) -> io::Result<()> {
    serde_json::to_writer(&mut *out, &agent_recent_payload(reply, scope, now_unix()))?;
    out.write_all(b"\n")?;
    out.flush()
}

#[cfg(test)]
pub fn agent_sizes_payload(replies: &[Value]) -> Value {
    agent_sizes_payload_with(replies, false)
}

/// The agent sizes reply; `exact_bytes` (`-b`) puts integer byte counts where the compact
/// reply has `14.5M`.
#[cfg(test)]
pub fn agent_sizes_payload_with(replies: &[Value], exact_bytes: bool) -> Value {
    agent_sizes_payload_with_subdirs(replies, exact_bytes, None)
}

fn format_agent_size_row(entry: &Value, exact_bytes: bool) -> Value {
    let path = agent_clean(entry["path"].as_str().unwrap_or(""));
    if let Some(err) = entry["error"].as_str() {
        json!([path, "err", err])
    } else {
        let bytes = entry["bytes"].as_u64().unwrap_or(0);
        let size: Value = if exact_bytes {
            bytes.into()
        } else {
            compact_size(bytes).into()
        };
        json!([
            path,
            size,
            entry["files"].as_u64().unwrap_or(0),
            entry["folders"].as_u64().unwrap_or(0)
        ])
    }
}

/// Agent `sizes` payload with optional sorted `# top_subdirs` breakdown (`EXP-W21-2`).
pub fn agent_sizes_payload_with_subdirs(
    replies: &[Value],
    exact_bytes: bool,
    subdirs: Option<&SizesSubdirBreakdown>,
) -> Value {
    let subdirs = subdirs.filter(|s| !s.folders.is_empty());
    let mut f = Vec::new();
    let mut us = 0u64;
    let mut cov = "complete";
    for r in replies {
        us += r["took_us"].as_u64().unwrap_or(0);
        if let Some(c) = r["coverage"].as_str()
            && c != "complete"
        {
            cov = c;
        }
        for e in r["folders"].as_array().into_iter().flatten() {
            f.push(format_agent_size_row(e, exact_bytes));
        }
    }
    let paths: Vec<String> = f
        .iter()
        .map(|row| row[0].as_str().unwrap_or("").to_owned())
        .collect();
    let mut sub_rows: Vec<Value> = subdirs
        .map(|bd| {
            bd.folders
                .iter()
                .map(|e| format_agent_size_row(e, exact_bytes))
                .collect()
        })
        .unwrap_or_default();
    let sub_paths: Vec<String> = sub_rows
        .iter()
        .map(|row| row[0].as_str().unwrap_or("").to_owned())
        .collect();

    let mut p = json!({});
    let base = if !sub_paths.is_empty() {
        let all_refs: Vec<&str> = paths
            .iter()
            .chain(sub_paths.iter())
            .map(String::as_str)
            .collect();
        let sep = path_sep(&all_refs);
        if paths.len() == 1 {
            let trimmed = paths[0].trim_end_matches(['/', '\\']);
            if !trimmed.is_empty() && sub_paths.iter().all(|s| under(s, trimmed, sep)) {
                trimmed.to_owned()
            } else {
                common_dir_prefix(&all_refs)
            }
        } else {
            common_dir_prefix(&all_refs)
        }
    } else if paths.len() > 1 {
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        common_dir_prefix(&refs)
    } else {
        String::new()
    };

    if !base.is_empty() {
        for (row, path) in f.iter_mut().zip(&paths) {
            row[0] = rel_to(path, &base).into();
        }
        for (row, path) in sub_rows.iter_mut().zip(&sub_paths) {
            row[0] = rel_to(path, &base).into();
        }
        p["b"] = base.into();
    }
    p["f"] = f.into();
    if let Some(bd) = subdirs {
        p["top_subdirs"] = sub_rows.into();
        p["top_subdirs_depth"] = (bd.depth as u64).into();
        p["top_subdirs_total"] = (bd.total_subdirs as u64).into();
        if let Some((ex_files, ex_bytes)) = compute_subdirs_excluded(replies, bd) {
            p["top_subdirs_excluded_files"] = ex_files.into();
            p["top_subdirs_excluded_bytes"] = ex_bytes.into();
        }
    }
    if cov != "complete" {
        p["cov"] = cov.into();
    }
    p["us"] = us.into();
    p
}

pub fn write_agent_sizes_with_subdirs(
    out: &mut impl Write,
    replies: &[Value],
    exact_bytes: bool,
    subdirs: Option<&SizesSubdirBreakdown>,
) -> io::Result<()> {
    serde_json::to_writer(
        &mut *out,
        &agent_sizes_payload_with_subdirs(replies, exact_bytes, subdirs),
    )?;
    out.write_all(b"\n")?;
    out.flush()
}

pub fn agent_info_payload(reply: &Value) -> Value {
    let mut p = json!({
        "root": agent_clean(reply["root"].as_str().unwrap_or("")),
        "entries": reply["entries"].as_u64().unwrap_or(0),
    });
    put_cov(&mut p, reply);
    if let Some(r) = reply["coverage_reason"].as_str()
        && !r.is_empty()
    {
        p["why"] = r.into();
    }
    if let Some(b) = reply["backend"].as_str() {
        p["be"] = b.into();
    }
    p
}

pub fn write_agent_info(out: &mut impl Write, reply: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *out, &agent_info_payload(reply))?;
    out.write_all(b"\n")?;
    out.flush()
}

#[cfg(test)]
mod agent_tests {
    use super::*;

    fn reply(trunc: bool, cov: &str) -> Value {
        json!({
            "ok": true, "took_us": 42, "root": "/data", "coverage": cov, "truncated": trunc,
            "hits": [
                {"path": "/data/pkg/src/a.toml", "kind": "file", "size": 0, "mtime": 100},
                {"path": "/data/pkg/inc", "kind": "dir", "size": 4096, "mtime": 100},
                {"path": "/data/pkg/l\tink\x1b[31m", "kind": "link", "size": 1500000, "mtime": 100},
            ],
            "directory_heatmap": [{"path": "/data/pkg/src", "hits": 9}, {"path": "/data", "hits": 2}]
        })
    }

    #[test]
    fn compact_sizes() {
        assert_eq!(compact_size(0), "0");
        assert_eq!(compact_size(387), "387");
        assert_eq!(compact_size(4096), "4K");
        assert_eq!(compact_size(1_468_006), "1.4M");
        assert_eq!(compact_size(2_254_857_831), "2.1G");
        assert_eq!(compact_size(10_086_000_000), "9.4G");
    }

    #[test]
    fn find_is_lossless_and_omits_defaults() {
        let p = agent_find_payload(&reply(false, "complete"), Some("/data/pkg"), 160);
        assert_eq!(p["b"], "/data/pkg");
        assert!(p.get("trunc").is_none() && p.get("cov").is_none() && p.get("hm").is_none());
        let h: Vec<&str> = p["h"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(h[0], "src/a.toml\t0\t1m");
        assert_eq!(h[1], "inc/\t\t1m");
        let rebuilt = format!(
            "{}/{}",
            p["b"].as_str().unwrap(),
            h[0].split('\t').next().unwrap()
        );
        assert_eq!(rebuilt, "/data/pkg/src/a.toml");
    }

    #[test]
    fn find_truncated_heatmap_and_noncomplete_cov() {
        let p = agent_find_payload(&reply(true, "building"), Some("/data"), 160);
        assert_eq!(p["trunc"], true);
        assert_eq!(p["cov"], "building");
        assert_eq!(p["hm"][0], json!(["pkg/src", 9]));
        assert_eq!(p["hm"][1], json!(["", 2]));
    }

    #[test]
    fn hostile_names_are_escaped_and_base_is_deepest_common_dir() {
        let p = agent_find_payload(&reply(false, "complete"), None, 160);
        let s = serde_json::to_string(&p).unwrap();
        assert!(!s.contains('\u{1b}'));
        let h = p["h"].as_array().unwrap();
        assert!(
            h[2].as_str()
                .unwrap()
                .starts_with("l\\x09ink\\x1b[31m@\t1.4M")
        );
        assert_eq!(p["b"], "/data/pkg");
        assert!(p.get("n").is_none());
    }

    #[test]
    fn base_goes_deeper_than_scope_and_stays_lossless() {
        let r = json!({"took_us": 1, "root": "/home/u", "coverage": "complete", "truncated": false,
        "hits": [
            {"path": "/home/u/proj/src/a.rs", "kind": "file", "size": 1, "mtime": 100},
            {"path": "/home/u/proj/src/b/c.rs", "kind": "file", "size": 1, "mtime": 100},
        ]});
        let p = agent_find_payload(&r, Some("/home/u"), 100);
        assert_eq!(p["b"], "/home/u/proj/src");
        assert_eq!(p["h"], json!(["a.rs\t1\t0s", "b/c.rs\t1\t0s"]));
        let empty = agent_find_payload(
            &json!({"hits": [], "root": "/home/u"}),
            Some("/home/u/x"),
            100,
        );
        assert_eq!(empty["b"], "/home/u/x");
        assert_eq!(empty["h"], json!([]));
    }

    #[test]
    fn sizes_factor_shared_base_for_multiple_paths() {
        let s = agent_sizes_payload(&[json!({"took_us": 3, "coverage": "complete", "folders": [
            {"path": "/h/u/a", "bytes": 2048, "files": 2, "folders": 1},
            {"path": "/h/u/b/c", "bytes": 1, "files": 1, "folders": 0}]})]);
        assert_eq!(
            s,
            json!({"b": "/h/u", "f": [["a", "2K", 2, 1], ["b/c", "1", 1, 0]], "us": 3})
        );
    }

    #[test]
    fn sizes_and_recent_compact() {
        let s = agent_sizes_payload(&[json!({"took_us": 2, "coverage": "complete",
            "folders": [{"path": "/d", "bytes": 10_086_000_000u64, "files": 213872, "folders": 15567}]})]);
        assert_eq!(s, json!({"f": [["/d", "9.4G", 213872, 15567]], "us": 2}));
        let r = agent_recent_payload(
            &json!({"took_us": 1, "root": "/data", "coverage": "stale",
            "hits": [{"path": "/data/x", "kind": "file", "size": 5, "mtime": 100}],
            "deleted": [{"path": "/data/y", "deleted_at": 100}]}),
            None,
            130,
        );
        assert_eq!(r["cov"], "stale");
        assert_eq!(r["m"][0], "x\t5\t30s");
        assert_eq!(r["d"][0], "y\t30s");
    }

    #[test]
    fn subdirs_excluded_reconciles_root_vs_top_subdirs_and_guards_partial_or_overlap() {
        let replies = vec![json!({
            "took_us": 10,
            "coverage": "complete",
            "folders": [{"path": "/repo", "bytes": 10_000, "files": 100, "folders": 12}]
        })];
        let complete = SizesSubdirBreakdown {
            depth: 2,
            total_subdirs: 2,
            folders: vec![
                json!({"path": "/repo/crates/a", "bytes": 6_000, "files": 40, "folders": 4}),
                json!({"path": "/repo/services/b", "bytes": 3_000, "files": 20, "folders": 3}),
            ],
        };
        assert_eq!(
            compute_subdirs_excluded(&replies, &complete),
            Some((40, 1_000))
        );
        let payload = agent_sizes_payload_with_subdirs(&replies, true, Some(&complete));
        assert_eq!(payload["top_subdirs_excluded_files"], 40);
        assert_eq!(payload["top_subdirs_excluded_bytes"], 1_000);

        // Truncated (`shown < total_subdirs`) must NOT falsely count hidden subdirs as excluded.
        let truncated = SizesSubdirBreakdown {
            depth: 2,
            total_subdirs: 3,
            folders: complete.folders.clone(),
        };
        assert_eq!(compute_subdirs_excluded(&replies, &truncated), None);

        // Exact 0 difference omits excluded fields cleanly.
        let zero_diff = SizesSubdirBreakdown {
            depth: 2,
            total_subdirs: 2,
            folders: vec![
                json!({"path": "/repo/crates/a", "bytes": 6_000, "files": 60, "folders": 4}),
                json!({"path": "/repo/services/b", "bytes": 4_000, "files": 40, "folders": 3}),
            ],
        };
        assert_eq!(compute_subdirs_excluded(&replies, &zero_diff), None);

        // Overlapping parents (`/repo` + `/repo/crates`) decline to subtract.
        let overlap = vec![json!({
            "took_us": 10,
            "coverage": "complete",
            "folders": [
                {"path": "/repo", "bytes": 10_000, "files": 100, "folders": 12},
                {"path": "/repo/crates", "bytes": 6_000, "files": 40, "folders": 4}
            ]
        })];
        assert_eq!(compute_subdirs_excluded(&overlap, &complete), None);
    }

    #[test]
    fn tty_footer_formats_counts_units_truncation_and_time() {
        assert_eq!(format_commas(0), "0");
        assert_eq!(format_commas(999), "999");
        assert_eq!(format_commas(1_000), "1,000");
        assert_eq!(format_commas(50_189), "50,189");
        assert_eq!(format_commas(1_416_933), "1,416,933");

        assert_eq!(format_elapsed_us(240), "0.24 ms");
        assert_eq!(format_elapsed_us(1_420), "1.42 ms");
        assert_eq!(format_elapsed_us(9_994), "9.99 ms");
        assert_eq!(format_elapsed_us(9_995), "10.0 ms");
        assert_eq!(format_elapsed_us(14_200), "14.2 ms");
        assert_eq!(format_elapsed_us(999_949), "999.9 ms");
        assert_eq!(format_elapsed_us(999_950), "1.00 s");
        assert_eq!(format_elapsed_us(1_240_000), "1.24 s");

        assert_eq!(
            format_tty_footer(
                ResultSummary::Exact(0),
                Some(1_416_933),
                SearchedUnit::Entries,
                240
            ),
            "(0 results, 1,416,933 entries searched, 0.24 ms)"
        );
        assert_eq!(
            format_tty_footer(ResultSummary::Exact(1), Some(1), SearchedUnit::Files, 240),
            "(1 result, 1 file searched, 0.24 ms)"
        );
        assert_eq!(
            format_tty_footer(
                ResultSummary::Exact(12),
                Some(1_870),
                SearchedUnit::Files,
                1_420
            ),
            "(12 results, 1,870 files searched, 1.42 ms)"
        );
        assert_eq!(
            format_tty_footer(ResultSummary::Exact(3), Some(1), SearchedUnit::Folders, 500),
            "(3 results, 1 folder searched, 0.50 ms)"
        );
        assert_eq!(
            format_tty_footer(
                ResultSummary::Exact(3),
                Some(42),
                SearchedUnit::Folders,
                500
            ),
            "(3 results, 42 folders searched, 0.50 ms)"
        );
        assert_eq!(
            format_tty_footer(
                ResultSummary::ShowingOf {
                    shown: 50,
                    total: 1_052
                },
                Some(50_189),
                SearchedUnit::Files,
                4_180
            ),
            "(showing 50 of 1,052 results, 50,189 files searched, 4.18 ms)"
        );
        assert_eq!(
            format_tty_footer(
                ResultSummary::ShowingFirstMore { shown: 200 },
                Some(1_416_933),
                SearchedUnit::Entries,
                310
            ),
            "(showing first 200 results, more available, 1,416,933 entries searched, 0.31 ms)"
        );
        assert_eq!(
            format_tty_footer(
                ResultSummary::ShowingFirstMore { shown: 1 },
                Some(1),
                SearchedUnit::Entries,
                100
            ),
            "(showing first 1 result, more available, 1 entry searched, 0.10 ms)"
        );
        assert_eq!(
            format_tty_footer(
                ResultSummary::ShowingFirstMore { shown: 0 },
                Some(500),
                SearchedUnit::Files,
                12_300
            ),
            "(0 results, more available, 500 files searched, 12.3 ms)"
        );
        assert_eq!(
            format_tty_footer(ResultSummary::Exact(2), None, SearchedUnit::Entries, 800),
            "(2 results, 0.80 ms)"
        );

        assert!(tty_color_enabled_with(false, None));
        assert!(tty_color_enabled_with(
            false,
            Some(std::ffi::OsStr::new(""))
        ));
        assert!(!tty_color_enabled_with(
            false,
            Some(std::ffi::OsStr::new("1"))
        ));
        assert!(!tty_color_enabled_with(true, None));

        let mut colored = Vec::new();
        write_tty_footer(&mut colored, "(1 result, 5 files searched, 0.10 ms)", true).unwrap();
        assert_eq!(
            String::from_utf8(colored).unwrap(),
            "\x1b[2m(1 result, 5 files searched, 0.10 ms)\x1b[0m\n"
        );
        let mut plain = Vec::new();
        write_tty_footer(&mut plain, "(1 result, 5 files searched, 0.10 ms)", false).unwrap();
        assert_eq!(
            String::from_utf8(plain).unwrap(),
            "(1 result, 5 files searched, 0.10 ms)\n"
        );
    }

    #[test]
    fn find_and_sizes_footer_helpers_handle_exact_and_truncated() {
        let exact = json!({"truncated": false, "total": 4});
        assert_eq!(find_result_summary(&exact, 4, 0), ResultSummary::Exact(4));

        let exact_trunc = json!({"truncated": true, "total": 1052, "total_is_lower_bound": false});
        assert_eq!(
            find_result_summary(&exact_trunc, 50, 0),
            ResultSummary::ShowingOf {
                shown: 50,
                total: 1052
            }
        );

        let lower_bound = json!({"truncated": true, "total": 200, "total_is_lower_bound": true});
        assert_eq!(
            find_result_summary(&lower_bound, 200, 0),
            ResultSummary::ShowingFirstMore { shown: 200 }
        );

        let replies = vec![json!({
            "took_us": 410,
            "folders": [{"path": "/repo", "bytes": 4096, "files": 1200, "folders": 85}]
        })];
        assert_eq!(
            format_sizes_tty_footer(&replies, None, 999),
            "(1 result, 1,285 entries searched, 0.41 ms)"
        );
        let bd = SizesSubdirBreakdown {
            depth: 1,
            total_subdirs: 12,
            folders: vec![
                json!({"path": "/repo/a", "bytes": 2000, "files": 500, "folders": 20}),
                json!({"path": "/repo/b", "bytes": 1000, "files": 300, "folders": 10}),
            ],
        };
        assert_eq!(
            format_sizes_tty_footer(&replies, Some(&bd), 999),
            "(showing 3 of 13 results, 1,285 entries searched, 0.41 ms)"
        );

        // Trigram-pruned exact total + legacy fallback without `scope_files` + early stop.
        let mut trigram = GrepTtySummary::new();
        let matches: Vec<_> = (1..=50)
            .map(|i| json!({"line": i, "col": 1, "text": format!("hit {i}")}))
            .collect();
        trigram.add(&json!({
            "took_us": 4_180,
            "candidates": 3,
            "scanned": 3,
            "trigram_pruned": 50_186,
            "scan_complete": true,
            "truncated": true,
            "total_matches": 1_052,
            "files": [{"path": "/repo/a.rs", "match_count": 50, "matches": matches}]
        }));
        assert_eq!(
            trigram.format_footer(999),
            "(showing 50 of 1,052 results, 50,189 files searched, 4.18 ms)"
        );

        let mut early = GrepTtySummary::new();
        early.add(&json!({
            "took_us": 14_200,
            "candidates": 3,
            "scanned": 3,
            "trigram_pruned": 50_186,
            "scan_complete": false,
            "truncated": true,
            "total_matches": 12,
            "files": [{"path": "/repo/a.rs", "match_count": 2, "matches": [
                {"line": 1, "col": 1, "text": "a"},
                {"line": 2, "col": 1, "text": "b"}
            ]}]
        }));
        assert_eq!(
            early.format_footer(999),
            "(showing first 2 results, more available, 50,189 files searched, 14.2 ms)"
        );
    }
}
