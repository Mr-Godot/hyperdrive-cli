//! Zero-I/O RAM codebase architecture map (`hyp map`) and match-centered sub-line windowing
//! (`EXP-W18-6`).
//!
//! - `hyp map [DIR] [--depth N]` queries `hyperdrive-helper`'s in-RAM index (`op: "sizes"` +
//!   `op: "find"`) to emit a `<= 180`-token structural overview in `< 2 ms` without opening any
//!   file contents on disk. Secret files (`.env*`, credentials) are tagged `[redacted-secret]`
//!   only.
//! - `window_around_match` preserves the leading declaration prefix (`<= 32` chars) plus `" ... "`
//!   and a match-centered window for long lines (`> 160` chars), strictly on UTF-8 char
//!   boundaries. Opt out via `HYP_NO_WINDOW=1`.

use crate::client;
use crate::format;
use crate::grep::{GrepOpts, Output};
use crate::tier0;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

const DEFAULT_DEPTH: usize = 2;
const MAX_DEPTH: usize = 4;
const DEFAULT_MAX_ENTRIES: usize = 12;
const MAX_ENTRIES_CAP: usize = 64;
/// Helper `op: "sizes"` hard path cap (`MAX_SIZE_PATHS = 256`).
const MAX_SIZE_PATHS: usize = 256;
/// Cap on auto-discovered subdirectories batched into one `op: "sizes"` IPC request.
const MAX_AUTO_SIZE_SUBDIRS: usize = 128;
/// Target byte budget (~180 BPE tokens at ~4 B/tok) for default `hyp map` output.
const DEFAULT_MAP_BYTE_BUDGET: usize = 720;
const MAX_WINDOW_FILES: usize = 8;
const MAX_WINDOW_FILE_BYTES: u64 = 64 * 1024 * 1024;
const FALLBACK_WALK_LIMIT: usize = 50_000;
const FALLBACK_WALK_BUDGET: Duration = Duration::from_millis(250);

const ARTIFACT_DIRS: &[&str] = &[
    "target",
    "node_modules",
    "dist",
    "build",
    "out",
    "__pycache__",
    "venv",
    ".venv",
    "vendor",
    "coverage",
    "Pods",
    "DerivedData",
    ".next",
    ".nuxt",
    ".cache",
    ".gradle",
];

const IGNORED_DOT_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".cache",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".venv",
    ".next",
    ".nuxt",
    ".gradle",
    ".DS_Store",
];

const SECRET_DOT_DIRS: &[&str] = &[".ssh", ".gnupg", ".aws", ".kube", ".vault"];

const LOCKFILES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "uv.lock",
    "poetry.lock",
    "Pipfile.lock",
    "composer.lock",
    "Gemfile.lock",
    "go.sum",
    "flake.lock",
    "Podfile.lock",
    "mix.lock",
];

/// Generic code sub-folders inside a single package; when a depth-1 directory contains only
/// these as subdirectories, treat the depth-1 directory itself as the leaf subsystem.
const GENERIC_PACKAGE_SUBDIRS: &[&str] = &[
    "src", "tests", "test", "benches", "bench", "examples", "docs", "include", "bin", "lib",
    "assets", "public", "static", "fixtures",
];

const PROBE_EXTS: &[&str] = &["rs", "ts", "tsx", "js", "py", "go", "c", "cpp"];
const SMALL_REPO_EXACT_FIND_CAP: u64 = 1_000;
const HELPER_HEATMAP_TOP_K: u64 = 32;

pub const MAP_HELP: &str = "\
{PROG} map - zero-I/O architecture map from helper RAM index

USAGE:
  {PROG} map [FLAGS] [DIR]

FLAGS:
  -d, --depth <N>        subsystem depth (1..=4, default 2)
  -n, --max-entries <N>  max subsystem rows (default 12, max 64)
  -b, --bytes            exact integer byte counts per subsystem
  -j, --json             structured JSON output
      --no-wait          do not wait for the first index build
  -h, --help             this help";

pub fn map_help_text(prog: &str) -> String {
    MAP_HELP.replace("{PROG}", prog)
}

pub fn print_map_help(prog: &str) {
    let _ = writeln!(io::stdout().lock(), "{}", map_help_text(prog));
}

#[derive(Debug, Clone)]
pub struct MapOpts {
    pub dir: PathBuf,
    pub depth: usize,
    pub max_entries: usize,
    pub explicit_max_entries: bool,
    pub exact_bytes: bool,
    pub explicit_bytes: bool,
    pub json: bool,
    pub no_wait: bool,
}

pub fn parse_map_args(args: &[String]) -> Result<Option<MapOpts>, String> {
    parse_map_args_at(args, Path::new("."))
}

pub fn parse_map_args_at(args: &[String], cwd: &Path) -> Result<Option<MapOpts>, String> {
    let mut depth = DEFAULT_DEPTH;
    let mut max_entries = DEFAULT_MAX_ENTRIES;
    let mut explicit_max_entries = false;
    let mut exact_bytes = false;
    let mut explicit_bytes = false;
    let mut json = false;
    let mut no_wait = false;
    let mut raw_dir: Option<String> = None;
    let mut i = 0;
    let mut after_ddash = false;
    while i < args.len() {
        let a = &args[i];
        if after_ddash {
            if raw_dir.is_some() {
                return Err(format!("unexpected extra path for map: {a}"));
            }
            raw_dir = Some(a.clone());
            i += 1;
            continue;
        }
        match a.as_str() {
            "--" => after_ddash = true,
            "-h" | "--help" => return Ok(None),
            "-j" | "--json" => json = true,
            "-a" | "--agent" => exact_bytes = true,
            "-b" | "--bytes" => {
                exact_bytes = true;
                explicit_bytes = true;
            }
            "--no-wait" => no_wait = true,
            "-d" | "--depth" => {
                i += 1;
                let v = args.get(i).ok_or("expected integer after --depth")?;
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("invalid --depth value: '{v}'"))?;
                depth = n.clamp(1, MAX_DEPTH);
            }
            s if s.starts_with("--depth=") => {
                let v = &s["--depth=".len()..];
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("invalid --depth value: '{v}'"))?;
                depth = n.clamp(1, MAX_DEPTH);
            }
            "-n" | "--max-entries" => {
                i += 1;
                let v = args.get(i).ok_or("expected integer after --max-entries")?;
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("invalid --max-entries value: '{v}'"))?;
                max_entries = n.clamp(1, MAX_ENTRIES_CAP);
                explicit_max_entries = true;
            }
            s if s.starts_with("--max-entries=") => {
                let v = &s["--max-entries=".len()..];
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("invalid --max-entries value: '{v}'"))?;
                max_entries = n.clamp(1, MAX_ENTRIES_CAP);
                explicit_max_entries = true;
            }
            s if s.starts_with('-') && s.len() > 1 => {
                return Err(format!(
                    "unknown map flag: {s} (map takes --depth, --max-entries, -j, --no-wait)"
                ));
            }
            other => {
                if raw_dir.is_some() {
                    return Err(format!("unexpected extra path for map: {other}"));
                }
                raw_dir = Some(other.to_owned());
            }
        }
        i += 1;
    }
    let dir = crate::canonical_dir_at(cwd, raw_dir.as_deref().unwrap_or("."))?;
    Ok(Some(MapOpts {
        dir,
        depth,
        max_entries,
        explicit_max_entries,
        exact_bytes,
        explicit_bytes,
        json,
        no_wait,
    }))
}

#[derive(Debug, Clone)]
pub struct SubsystemStat {
    pub rel: String,
    pub path: PathBuf,
    pub files: u64,
    pub bytes: u64,
    pub exts: Vec<(String, u64)>,
    pub exact_exts: bool,
}

#[derive(Debug, Clone)]
pub enum HiddenEntry {
    Dir {
        name: String,
        files: usize,
        samples: Vec<String>,
        has_redacted: bool,
    },
    File(String),
    RedactedSecret(String),
}

#[derive(Debug, Clone)]
pub struct ArtifactEntry {
    pub name: String,
    pub files: Option<u64>,
    pub is_dir: bool,
}

#[derive(Debug, Clone)]
pub struct RepoMap {
    pub base: PathBuf,
    pub total_files: u64,
    pub total_bytes: u64,
    pub depth: usize,
    pub subsystems: Vec<SubsystemStat>,
    pub hidden: Vec<HiddenEntry>,
    pub artifacts: Vec<ArtifactEntry>,
    pub used_helper: bool,
}

#[derive(Default)]
struct ShallowTree {
    subsystems: Vec<PathBuf>,
    artifact_dirs: Vec<PathBuf>,
    lockfiles: Vec<String>,
    hidden: Vec<HiddenEntry>,
}

fn is_artifact_dir(name: &str) -> bool {
    ARTIFACT_DIRS.iter().any(|a| name.eq_ignore_ascii_case(a))
}

fn is_ignored_dot_dir(name: &str) -> bool {
    IGNORED_DOT_DIRS
        .iter()
        .any(|d| name.eq_ignore_ascii_case(d))
}

fn is_secret_dot_dir(name: &str) -> bool {
    SECRET_DOT_DIRS.iter().any(|d| name.eq_ignore_ascii_case(d))
}

fn is_lockfile(name: &str) -> bool {
    LOCKFILES.iter().any(|l| name.eq_ignore_ascii_case(l))
}

fn is_secret_map_name(name: &str) -> bool {
    tier0::is_secret_file(name)
        || (name.len() >= 4 && name[..4].eq_ignore_ascii_case(".env"))
        || is_secret_dot_dir(name)
}

fn is_generic_pkg_subdir(name: &str) -> bool {
    GENERIC_PACKAGE_SUBDIRS
        .iter()
        .any(|g| name.eq_ignore_ascii_case(g))
}

fn rel_slash(path: &Path, base: &Path) -> String {
    let rel = path.strip_prefix(base).unwrap_or(path);
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn read_dir_sorted(dir: &Path) -> Vec<(String, PathBuf, bool)> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        items.push((name, entry.path(), ft.is_dir()));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items
}

fn scan_hidden_dir(dir: &Path, name: String) -> HiddenEntry {
    let mut files = 0usize;
    let mut samples = Vec::new();
    let mut has_redacted = false;
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    let mut visited = 0usize;
    while let Some((cur, d)) = stack.pop() {
        if visited >= 16 {
            break;
        }
        visited += 1;
        for (child_name, child_path, is_dir) in read_dir_sorted(&cur) {
            if is_secret_map_name(&child_name) {
                has_redacted = true;
                continue;
            }
            if is_dir {
                if d < 1 && !is_ignored_dot_dir(&child_name) {
                    stack.push((child_path, d + 1));
                }
            } else {
                files += 1;
                if samples.len() < 4 {
                    let display = if d == 0 {
                        child_name
                    } else {
                        rel_slash(&child_path, dir)
                    };
                    samples.push(display);
                }
            }
        }
    }
    HiddenEntry::Dir {
        name,
        files,
        samples,
        has_redacted,
    }
}

fn collect_subsystems_recursive(
    dir: &Path,
    cur_depth: usize,
    target_depth: usize,
    out: &mut Vec<PathBuf>,
    budget: &mut usize,
) {
    if *budget == 0 || out.len() >= 192 {
        return;
    }
    *budget -= 1;
    let children: Vec<(String, PathBuf)> = read_dir_sorted(dir)
        .into_iter()
        .filter(|(n, _, is_dir)| *is_dir && !n.starts_with('.') && !is_artifact_dir(n))
        .map(|(n, p, _)| (n, p))
        .collect();
    if cur_depth >= target_depth || children.is_empty() {
        out.push(dir.to_path_buf());
        return;
    }
    // If every subdirectory is a generic single-package folder (src, tests, benches, ...),
    // treat this directory itself as the subsystem rather than exploding into `foo/src`.
    if children.iter().all(|(n, _)| is_generic_pkg_subdir(n)) {
        out.push(dir.to_path_buf());
        return;
    }
    for (_, child) in children {
        if out.len() >= 192 {
            break;
        }
        if cur_depth + 1 >= target_depth {
            out.push(child);
        } else {
            collect_subsystems_recursive(&child, cur_depth + 1, target_depth, out, budget);
        }
    }
}

/// Discovered non-artifact subdirectories for `hyp sizes` auto-depth or explicit `-d <N>`.
#[derive(Debug, Default)]
pub(crate) struct DiscoveredSubdirs {
    pub paths: Vec<PathBuf>,
    /// Per-root grouping aligned with the input `roots` slice (for `mixed_roots` fallback).
    pub per_root: Vec<Vec<PathBuf>>,
    pub effective_depth: usize,
    pub total_discovered: usize,
}

fn collect_size_subdirs_recursive(
    dir: &Path,
    cur_depth: usize,
    target_depth: usize,
    explicit_depth: bool,
    out: &mut Vec<(PathBuf, usize)>,
    budget: &mut usize,
    scan_cap: usize,
) {
    if *budget == 0 || out.len() >= scan_cap {
        return;
    }
    *budget -= 1;
    let children: Vec<(String, PathBuf)> = read_dir_sorted(dir)
        .into_iter()
        .filter(|(n, _, is_dir)| *is_dir && !n.starts_with('.') && !is_artifact_dir(n))
        .map(|(n, p, _)| (n, p))
        .collect();
    if children.is_empty() {
        if cur_depth > 0 {
            out.push((dir.to_path_buf(), cur_depth));
        }
        return;
    }
    // Zero-byte guard on leaf packages (`T4`/`T7`): when `--depth` is not explicit and every
    // visible non-artifact child is a generic single-package folder (`src`, `tests`, `benches`,
    // `examples`, `docs`, ...), stop here. At `cur_depth == 0` emit nothing; at `cur_depth > 0`
    // emit the package directory itself.
    if !explicit_depth && children.iter().all(|(n, _)| is_generic_pkg_subdir(n)) {
        if cur_depth > 0 {
            out.push((dir.to_path_buf(), cur_depth));
        }
        return;
    }
    if cur_depth >= target_depth {
        if cur_depth > 0 {
            out.push((dir.to_path_buf(), cur_depth));
        }
        return;
    }
    for (_, child) in children {
        if out.len() >= scan_cap {
            break;
        }
        if cur_depth + 1 >= target_depth {
            out.push((child, cur_depth + 1));
        } else {
            collect_size_subdirs_recursive(
                &child,
                cur_depth + 1,
                target_depth,
                explicit_depth,
                out,
                budget,
                scan_cap,
            );
        }
    }
}

/// Discovers visible non-artifact subdirectories under `roots` for `hyp sizes`, capped at
/// `<= 128` paths so every breakdown fits in a single batched `op: "sizes"` IPC request.
pub(crate) fn discover_size_subdirs(
    roots: &[PathBuf],
    target_depth: usize,
    explicit_depth: bool,
) -> DiscoveredSubdirs {
    let depth = target_depth.clamp(1, 3);
    let max_paths = MAX_AUTO_SIZE_SUBDIRS.min(MAX_SIZE_PATHS.saturating_sub(roots.len()));
    let mut res = DiscoveredSubdirs {
        per_root: vec![Vec::new(); roots.len()],
        ..DiscoveredSubdirs::default()
    };
    if max_paths == 0 {
        return res;
    }

    let root_set: HashSet<&Path> = roots.iter().map(PathBuf::as_path).collect();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut budget = 256usize;
    let scan_cap = 256usize;

    for (root_idx, root) in roots.iter().enumerate() {
        let mut found = Vec::new();
        collect_size_subdirs_recursive(
            root,
            0,
            depth,
            explicit_depth,
            &mut found,
            &mut budget,
            scan_cap,
        );
        for (sub_path, sub_depth) in found {
            if root_set.contains(sub_path.as_path()) || !seen.insert(sub_path.clone()) {
                continue;
            }
            res.total_discovered += 1;
            if res.paths.len() < max_paths {
                res.effective_depth = res.effective_depth.max(sub_depth);
                res.per_root[root_idx].push(sub_path.clone());
                res.paths.push(sub_path);
            }
        }
    }
    if !res.paths.is_empty() && res.effective_depth == 0 {
        res.effective_depth = depth;
    }
    res
}

/// Discovers shallow structure (`depth 1..=target_depth`), top-level artifacts, lockfiles, and
/// non-secret/redacted dotfiles with zero file content opens.
fn discover_structure(root: &Path, depth: usize) -> ShallowTree {
    let mut tree = ShallowTree::default();
    let mut top_dirs = Vec::new();
    for (name, path, is_dir) in read_dir_sorted(root) {
        if is_dir && is_artifact_dir(&name) {
            tree.artifact_dirs.push(path);
            continue;
        }
        if name.starts_with('.') {
            if is_ignored_dot_dir(&name) {
                continue;
            }
            if is_secret_map_name(&name) {
                tree.hidden.push(HiddenEntry::RedactedSecret(name));
            } else if is_dir {
                let entry = scan_hidden_dir(&path, name);
                if matches!(
                    &entry,
                    HiddenEntry::Dir {
                        files,
                        has_redacted,
                        ..
                    } if *files > 0 || *has_redacted
                ) {
                    tree.hidden.push(entry);
                }
            } else {
                tree.hidden.push(HiddenEntry::File(name));
            }
            continue;
        }
        if is_dir {
            top_dirs.push(path);
        } else if is_lockfile(&name) {
            tree.lockfiles.push(name);
        }
    }
    let mut budget = 64usize;
    for d in top_dirs {
        if depth <= 1 {
            tree.subsystems.push(d);
        } else {
            collect_subsystems_recursive(&d, 1, depth, &mut tree.subsystems, &mut budget);
        }
    }
    tree
}

fn normalized_ext(path: &Path) -> Option<String> {
    let ext = path.extension()?.to_str()?;
    if ext.is_empty() || ext.len() > 10 || !ext.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let lower = ext.to_ascii_lowercase();
    if SKIP_MAP_EXTS.contains(&lower.as_str()) {
        return None;
    }
    Some(lower)
}

fn top_exts(counts: &HashMap<String, u64>, exact: bool) -> Vec<(String, u64)> {
    let mut pairs: Vec<(String, u64)> = counts.iter().map(|(k, &v)| (k.clone(), v)).collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    if exact {
        pairs.truncate(3);
        return pairs;
    }
    let sample_total: u64 = pairs.iter().map(|(_, v)| *v).sum();
    if sample_total == 0 {
        return Vec::new();
    }
    pairs
        .into_iter()
        .take(3)
        .filter_map(|(k, v)| {
            let pct = (v.saturating_mul(100) + sample_total / 2) / sample_total;
            (pct > 0).then_some((k, pct))
        })
        .collect()
}

fn collect_ext_counts_from_hits(
    hits: &[Value],
    subsystems: &[PathBuf],
) -> Vec<HashMap<String, u64>> {
    // Match longest subsystem prefix first.
    let mut by_len: Vec<(usize, &PathBuf)> = subsystems.iter().enumerate().collect();
    by_len.sort_by_key(|a| std::cmp::Reverse(a.1.as_os_str().len()));
    let mut counts: Vec<HashMap<String, u64>> = vec![HashMap::new(); subsystems.len()];
    for hit in hits {
        let Some(raw) = hit["path"].as_str() else {
            continue;
        };
        let p = Path::new(raw);
        let Some(ext) = normalized_ext(p) else {
            continue;
        };
        for &(idx, sub) in &by_len {
            if p.starts_with(sub) {
                *counts[idx].entry(ext).or_insert(0) += 1;
                break;
            }
        }
    }
    counts
}

const SKIP_MAP_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "svg", "pdf", "zip", "gz", "tgz", "tar", "lock",
    "map", "wasm", "o", "a", "so", "dylib", "dll", "exe", "bin", "db", "sqlite", "hdtri",
];

fn collect_ext_counts_from_heatmap(
    client: &mut client::HelperClient,
    scope: &Path,
    subsystems: &[PathBuf],
) -> Vec<HashMap<String, u64>> {
    let mut by_len: Vec<(usize, &PathBuf)> = subsystems.iter().enumerate().collect();
    by_len.sort_by_key(|a| std::cmp::Reverse(a.1.as_os_str().len()));
    let mut counts: Vec<HashMap<String, u64>> = vec![HashMap::new(); subsystems.len()];
    let scope_str = scope.to_string_lossy().into_owned();
    for &ext in PROBE_EXTS {
        let req = json!({
            "op": "find",
            "scope": scope_str,
            "kind": "file",
            "ext": ext,
            "not_path_words": ["target", "node_modules", "dist", "build", ".venv", "__pycache__"],
            "limit": 1,
            "heatmap": HELPER_HEATMAP_TOP_K,
            "finder_hidden": false,
            "show_hidden": false,
        });
        let Ok(rep) = client.request(req) else {
            continue;
        };
        if rep["ok"] != true {
            continue;
        }
        let Some(rows) = rep["directory_heatmap"].as_array() else {
            continue;
        };
        for row in rows {
            let Some(dir_str) = row["path"].as_str() else {
                continue;
            };
            let hits = row["hits"].as_u64().unwrap_or(0);
            if hits == 0 {
                continue;
            }
            let dir_path = Path::new(dir_str);
            for &(idx, sub) in &by_len {
                if dir_path.starts_with(sub) {
                    *counts[idx].entry(ext.to_owned()).or_insert(0) += hits;
                    break;
                }
            }
        }
    }
    counts
}

fn build_map_via_helper(
    opts: &MapOpts,
    tree: &ShallowTree,
    client: &mut client::HelperClient,
) -> Option<RepoMap> {
    // Batch `[root, ...subsystems, ...artifact_dirs]` into one `op: "sizes"` RAM call.
    let mut size_paths: Vec<PathBuf> = Vec::with_capacity(
        (1 + tree.subsystems.len() + tree.artifact_dirs.len()).min(MAX_SIZE_PATHS),
    );
    size_paths.push(opts.dir.clone());
    let max_subs = MAX_SIZE_PATHS.saturating_sub(1 + tree.artifact_dirs.len().min(16));
    let used_subs = tree.subsystems.len().min(max_subs);
    size_paths.extend(tree.subsystems[..used_subs].iter().cloned());
    let art_start = size_paths.len();
    let used_arts = tree
        .artifact_dirs
        .len()
        .min(MAX_SIZE_PATHS.saturating_sub(art_start));
    size_paths.extend(tree.artifact_dirs[..used_arts].iter().cloned());

    let req = json!({
        "op": "sizes",
        "paths": size_paths.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
    });
    let sizes_reply = client.request_waiting_for_base(req, !opts.no_wait).ok()?;
    if sizes_reply["ok"] != true {
        return None;
    }
    let folders = sizes_reply["folders"].as_array()?;
    let root_folder = folders.first()?;
    if root_folder.get("error").is_some() {
        return None;
    }
    let total_files = root_folder["files"].as_u64().unwrap_or(0);
    let total_bytes = root_folder["bytes"].as_u64().unwrap_or(0);

    // Language breakdown in helper RAM: exact full scan for small repos (`<= 1,000` files);
    // zero-bias O(1) extension `directory_heatmap` probes (`limit: 1`) for large 50k+ repos.
    let (ext_maps, exact_exts) = if total_files <= SMALL_REPO_EXACT_FIND_CAP {
        let find_req = json!({
            "op": "find",
            "scope": opts.dir.to_string_lossy(),
            "kind": "file",
            "globs": ["*"],
            "not_path_words": ["target", "node_modules", "dist", "build", ".venv", "__pycache__"],
            "limit": SMALL_REPO_EXACT_FIND_CAP,
            "finder_hidden": false,
            "show_hidden": false,
        });
        match client.request(find_req) {
            Ok(rep) if rep["ok"] == true => {
                let truncated = rep["truncated"].as_bool().unwrap_or(true);
                let hits = rep["hits"].as_array().map(Vec::as_slice).unwrap_or(&[]);
                (
                    collect_ext_counts_from_hits(hits, &tree.subsystems[..used_subs]),
                    !truncated,
                )
            }
            _ => (vec![HashMap::new(); used_subs], false),
        }
    } else {
        (
            collect_ext_counts_from_heatmap(client, &opts.dir, &tree.subsystems[..used_subs]),
            true,
        )
    };

    let mut subsystems = Vec::with_capacity(used_subs);
    for (idx, sub_path) in tree.subsystems[..used_subs].iter().enumerate() {
        let Some(f) = folders.get(1 + idx) else {
            continue;
        };
        if f.get("error").is_some() {
            continue;
        }
        let files = f["files"].as_u64().unwrap_or(0);
        let bytes = f["bytes"].as_u64().unwrap_or(0);
        if files == 0 && bytes == 0 {
            continue;
        }
        subsystems.push(SubsystemStat {
            rel: rel_slash(sub_path, &opts.dir),
            path: sub_path.clone(),
            files,
            bytes,
            exts: top_exts(&ext_maps[idx], exact_exts),
            exact_exts,
        });
    }
    subsystems.sort_by(|a, b| {
        b.files
            .cmp(&a.files)
            .then_with(|| b.bytes.cmp(&a.bytes))
            .then_with(|| a.rel.cmp(&b.rel))
    });

    let mut artifacts = Vec::new();
    for (idx, art_path) in tree.artifact_dirs[..used_arts].iter().enumerate() {
        let files = folders
            .get(art_start + idx)
            .filter(|f| f.get("error").is_none())
            .and_then(|f| f["files"].as_u64());
        let name = art_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !name.is_empty() {
            artifacts.push(ArtifactEntry {
                name,
                files,
                is_dir: true,
            });
        }
    }
    for lf in &tree.lockfiles {
        artifacts.push(ArtifactEntry {
            name: lf.clone(),
            files: None,
            is_dir: false,
        });
    }

    Some(RepoMap {
        base: opts.dir.clone(),
        total_files,
        total_bytes,
        depth: opts.depth,
        subsystems,
        hidden: tree.hidden.clone(),
        artifacts,
        used_helper: true,
    })
}

fn walk_folder_metadata(
    root: &Path,
    skip_artifacts: bool,
    deadline: Instant,
    remaining: &mut usize,
) -> (u64, u64, HashMap<String, u64>, bool) {
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut exts: HashMap<String, u64> = HashMap::new();
    let mut complete = true;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if Instant::now() >= deadline || *remaining == 0 {
            complete = false;
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if *remaining == 0 {
                complete = false;
                break;
            }
            *remaining -= 1;
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if ft.is_dir() {
                if name_str.starts_with('.') || (skip_artifacts && is_artifact_dir(&name_str)) {
                    continue;
                }
                stack.push(entry.path());
            } else if ft.is_file() {
                if name_str.starts_with('.') {
                    continue;
                }
                files += 1;
                if let Ok(m) = entry.metadata() {
                    bytes += m.len();
                }
                if let Some(ext) = normalized_ext(&entry.path()) {
                    *exts.entry(ext).or_insert(0) += 1;
                }
            }
        }
    }
    (files, bytes, exts, complete)
}

/// Bounded local metadata-only fallback when helper is unavailable or `opts.dir` is outside
/// indexed roots (never opens file contents).
fn build_map_fallback(opts: &MapOpts, tree: &ShallowTree) -> RepoMap {
    let deadline = Instant::now() + FALLBACK_WALK_BUDGET;
    let mut remaining = FALLBACK_WALK_LIMIT;
    let mut subsystems = Vec::with_capacity(tree.subsystems.len());
    let mut sub_files = 0u64;
    let mut sub_bytes = 0u64;
    for sub in &tree.subsystems {
        let (f, b, exts, exact) = walk_folder_metadata(sub, true, deadline, &mut remaining);
        sub_files += f;
        sub_bytes += b;
        if f > 0 || b > 0 {
            subsystems.push(SubsystemStat {
                rel: rel_slash(sub, &opts.dir),
                path: sub.clone(),
                files: f,
                bytes: b,
                exts: top_exts(&exts, exact),
                exact_exts: exact,
            });
        }
    }
    // Count top-level visible files under `opts.dir`.
    let mut root_files = sub_files;
    let mut root_bytes = sub_bytes;
    for (name, path, is_dir) in read_dir_sorted(&opts.dir) {
        if !is_dir && !name.starts_with('.') {
            root_files += 1;
            if let Ok(m) = fs::metadata(&path) {
                root_bytes += m.len();
            }
        }
    }
    subsystems.sort_by(|a, b| {
        b.files
            .cmp(&a.files)
            .then_with(|| b.bytes.cmp(&a.bytes))
            .then_with(|| a.rel.cmp(&b.rel))
    });
    let mut artifacts = Vec::new();
    for art in &tree.artifact_dirs {
        let mut art_rem = 5_000usize;
        let (f, b, _, _) = walk_folder_metadata(art, false, deadline, &mut art_rem);
        root_files += f;
        root_bytes += b;
        let name = art
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !name.is_empty() {
            artifacts.push(ArtifactEntry {
                name,
                files: Some(f),
                is_dir: true,
            });
        }
    }
    for lf in &tree.lockfiles {
        artifacts.push(ArtifactEntry {
            name: lf.clone(),
            files: None,
            is_dir: false,
        });
    }
    RepoMap {
        base: opts.dir.clone(),
        total_files: root_files,
        total_bytes: root_bytes,
        depth: opts.depth,
        subsystems,
        hidden: tree.hidden.clone(),
        artifacts,
        used_helper: false,
    }
}

pub fn build_map(opts: &MapOpts) -> RepoMap {
    let mut client = None;
    let mut tried_connect = false;
    build_map_with_client(opts, &mut client, &mut tried_connect)
}

pub fn build_map_with_client(
    opts: &MapOpts,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> RepoMap {
    let tree = discover_structure(&opts.dir, opts.depth);
    let force_tier0 = env::var_os("HYPERDRIVE_TIER0").is_some_and(|v| v == "1");
    if !force_tier0 && shared_client.is_none() && !*tried_connect {
        *tried_connect = true;
        if let Ok(c) = client::HelperClient::connect_or_spawn() {
            *shared_client = Some(c);
        }
    }
    if !force_tier0
        && let Some(client) = shared_client.as_mut()
        && let Some(map) = build_map_via_helper(opts, &tree, client)
    {
        return map;
    }
    build_map_fallback(opts, &tree)
}

fn format_hidden_line(hidden: &[HiddenEntry]) -> Option<String> {
    if hidden.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    let mut plain_files = Vec::new();
    for item in hidden {
        match item {
            HiddenEntry::Dir {
                name,
                files,
                samples,
                has_redacted,
            } => {
                if !samples.is_empty() {
                    let mut list = samples.join(", ");
                    if *files > samples.len() {
                        list.push_str(", ...");
                    }
                    let extra = if *has_redacted {
                        " +[redacted-secret]"
                    } else {
                        ""
                    };
                    parts.push(format!("{name}/ ({files}f: {list}{extra})"));
                } else if *has_redacted {
                    parts.push(format!("{name}/ [redacted-secret]"));
                }
            }
            HiddenEntry::File(name) => plain_files.push(name.clone()),
            HiddenEntry::RedactedSecret(name) => {
                parts.push(format!("{name} [redacted-secret]"));
            }
        }
    }
    if !plain_files.is_empty() {
        let shown: Vec<&str> = plain_files.iter().take(4).map(String::as_str).collect();
        let tail = if plain_files.len() > 4 { ", ..." } else { "" };
        parts.push(format!("dotfiles: {}{tail}", shown.join(", ")));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("  "))
    }
}

fn format_artifacts_line(artifacts: &[ArtifactEntry]) -> Option<String> {
    if artifacts.is_empty() {
        return None;
    }
    let mut items = Vec::new();
    for art in artifacts.iter().take(8) {
        if art.is_dir {
            match art.files {
                Some(n) if n > 0 => items.push(format!("{}/ ({n}f)", art.name)),
                _ => items.push(format!("{}/", art.name)),
            }
        } else {
            items.push(art.name.clone());
        }
    }
    if artifacts.len() > 8 {
        items.push(format!("+{} more", artifacts.len() - 8));
    }
    Some(format!("artifacts_excluded: {}", items.join(", ")))
}

fn format_subsystem_line(sub: &SubsystemStat, exact_bytes: bool) -> String {
    let size = if exact_bytes {
        format!("{}B", sub.bytes)
    } else {
        format::format_bytes(sub.bytes)
    };
    if sub.exts.is_empty() {
        format!("{} ({}f, {size})", sub.rel, sub.files)
    } else {
        let exts: Vec<String> = sub
            .exts
            .iter()
            .map(|(ext, n)| {
                if sub.exact_exts {
                    format!("{ext}:{n}")
                } else {
                    format!("{ext}:{n}%")
                }
            })
            .collect();
        format!("{} ({}f, {size}, {})", sub.rel, sub.files, exts.join(" "))
    }
}

/// Renders the compact column-0 map (`<= 180` BPE tokens by default).
pub fn render_map_text(map: &RepoMap, max_entries: usize, enforce_default_budget: bool) -> String {
    render_map_text_with(map, max_entries, enforce_default_budget, false)
}

/// Renders the compact column-0 map, optionally with exact integer byte counts (`51423102B`)
/// in agent TOON mode so agents never need a follow-up `hyp sizes -b` turn.
pub fn render_map_text_with(
    map: &RepoMap,
    max_entries: usize,
    enforce_default_budget: bool,
    exact_bytes: bool,
) -> String {
    let base = format::agent_clean(&map.base.to_string_lossy());
    let header = format!(
        "# map files={} bytes={} base={base}",
        map.total_files, map.total_bytes
    );
    let hidden_line = format_hidden_line(&map.hidden);
    let art_line = format_artifacts_line(&map.artifacts);
    let footer = "# end";

    let reserved = header.len()
        + 1
        + hidden_line.as_ref().map_or(0, |l| l.len() + 1)
        + art_line.as_ref().map_or(0, |l| l.len() + 1)
        + footer.len()
        + 24;
    let budget = if enforce_default_budget {
        DEFAULT_MAP_BYTE_BUDGET
    } else {
        usize::MAX
    };

    let mut rows = Vec::new();
    let mut used = reserved;
    let limit = max_entries.min(map.subsystems.len());
    for sub in &map.subsystems[..limit] {
        let line = format_subsystem_line(sub, exact_bytes);
        if !rows.is_empty() && used + line.len() + 1 > budget {
            break;
        }
        used += line.len() + 1;
        rows.push(line);
    }
    let omitted = map.subsystems.len().saturating_sub(rows.len());

    let mut out = String::with_capacity(used + 32);
    out.push_str(&header);
    out.push('\n');
    for r in rows {
        out.push_str(&r);
        out.push('\n');
    }
    if omitted > 0 {
        out.push_str(&format!("# +{omitted} more dirs\n"));
    }
    if let Some(h) = hidden_line {
        out.push_str(&h);
        out.push('\n');
    }
    if let Some(a) = art_line {
        out.push_str(&a);
        out.push('\n');
    }
    out.push_str(footer);
    out.push('\n');
    out
}

pub fn render_map_json(map: &RepoMap, max_entries: usize) -> Value {
    let subs: Vec<Value> = map
        .subsystems
        .iter()
        .take(max_entries)
        .map(|s| {
            let exts: BTreeMap<&str, u64> = s.exts.iter().map(|(k, v)| (k.as_str(), *v)).collect();
            json!({
                "path": s.rel,
                "files": s.files,
                "bytes": s.bytes,
                "exts": exts,
                "exact_exts": s.exact_exts,
            })
        })
        .collect();
    let hidden: Vec<Value> = map
        .hidden
        .iter()
        .map(|h| match h {
            HiddenEntry::Dir {
                name,
                files,
                samples,
                has_redacted,
            } => json!({
                "kind": "dir",
                "name": name,
                "files": files,
                "samples": samples,
                "has_redacted": has_redacted,
            }),
            HiddenEntry::File(name) => json!({"kind": "file", "name": name}),
            HiddenEntry::RedactedSecret(name) => {
                json!({"kind": "redacted_secret", "name": name})
            }
        })
        .collect();
    let artifacts: Vec<Value> = map
        .artifacts
        .iter()
        .map(|a| json!({"name": a.name, "is_dir": a.is_dir, "files": a.files}))
        .collect();
    json!({
        "base": map.base.to_string_lossy(),
        "files": map.total_files,
        "bytes": map.total_bytes,
        "depth": map.depth,
        "source": if map.used_helper { "helper_ram" } else { "local_walk" },
        "subsystems": subs,
        "hidden": hidden,
        "artifacts_excluded": artifacts,
    })
}

pub fn run_map(prog: &str, opts: MapOpts) -> Result<i32, String> {
    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(16 * 1024, stdout.lock());
    let mut client = None;
    let mut tried_connect = false;
    run_map_with_client(prog, opts, &mut out, &mut client, &mut tried_connect)
}

pub fn run_map_with_client(
    _prog: &str,
    opts: MapOpts,
    out: &mut impl Write,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    let map = build_map_with_client(&opts, shared_client, tried_connect);
    if opts.json {
        let v = render_map_json(&map, opts.max_entries);
        if let Err(e) = serde_json::to_writer(&mut *out, &v) {
            if e.io_error_kind() == Some(io::ErrorKind::BrokenPipe) {
                return Ok(0);
            }
            return Err(e.to_string());
        }
        if let Err(e) = out.write_all(b"\n") {
            if crate::grep::is_broken_pipe(&e) {
                return Ok(0);
            }
            return Err(e.to_string());
        }
    } else {
        let text = render_map_text_with(
            &map,
            opts.max_entries,
            !opts.explicit_max_entries,
            opts.exact_bytes,
        );
        if let Err(e) = out.write_all(text.as_bytes()) {
            if crate::grep::is_broken_pipe(&e) {
                return Ok(0);
            }
            return Err(e.to_string());
        }
    }
    if let Err(e) = out.flush() {
        if crate::grep::is_broken_pipe(&e) {
            return Ok(0);
        }
        return Err(e.to_string());
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// Match-centered UTF-8-safe sub-line windowing (`HYP_NO_WINDOW=1` opt-out)
// ---------------------------------------------------------------------------

/// Runtime opt-out gate (`HYP_NO_WINDOW=1`) for single-binary A/B ablation.
pub fn windowing_disabled() -> bool {
    env::var_os("HYP_NO_WINDOW").is_some_and(|v| v == "1")
}

/// Converts a raw byte offset in `s` to its 0-based UTF-8 character index without ever slicing
/// mid-codepoint.
pub fn byte_offset_to_char(s: &str, byte_offset: usize) -> usize {
    s.char_indices()
        .take_while(|&(byte_idx, _)| byte_idx < byte_offset)
        .count()
}

/// UTF-8-safe substring slice by `[start_char..end_char]` character indices.
fn slice_chars(s: &str, start_char: usize, end_char: usize) -> &str {
    if start_char >= end_char {
        return "";
    }
    let mut start_byte = s.len();
    let mut end_byte = s.len();
    for (ci, (bi, _)) in s.char_indices().enumerate() {
        if ci == start_char {
            start_byte = bi;
        }
        if ci == end_char {
            end_byte = bi;
            break;
        }
    }
    if start_byte >= end_byte {
        ""
    } else {
        &s[start_byte..end_byte]
    }
}

/// Match-centered sub-line windowing preserving the leading declaration prefix (`<= 32` chars)
/// when `col_char > cap - 32`, returning `(text, was_windowed)`. Always `<= cap` chars and
/// strictly UTF-8 char-boundary safe.
pub fn window_around_match_flagged(line: &str, col_char: usize, cap: usize) -> (String, bool) {
    let total = line.chars().count();
    if total <= cap {
        return (line.to_owned(), false);
    }
    if cap < 16 {
        let keep = cap.saturating_sub(3);
        let mut out = slice_chars(line, 0, keep).to_owned();
        if cap >= 3 {
            out.push_str("...");
        }
        return (out, true);
    }
    let right_guard = cap.saturating_sub(32);
    if col_char <= right_guard {
        let mut out = slice_chars(line, 0, cap - 3).to_owned();
        out.push_str("...");
        return (out, true);
    }

    let prefix_chars = 32.min(cap / 3);
    const SEP: &str = " ... ";
    let win_budget = cap.saturating_sub(prefix_chars + SEP.len());
    let left_ctx = 35.min(win_budget / 3);
    let col_clamped = col_char.min(total);
    let raw_start = col_clamped.saturating_sub(left_ctx).max(prefix_chars);
    let prefix = slice_chars(line, 0, prefix_chars);

    if raw_start + win_budget >= total {
        // Window reaches the end of the line: use full remaining budget, no trailing ellipsis.
        let start = total.saturating_sub(win_budget).max(prefix_chars);
        let tail = slice_chars(line, start, total);
        let mut out = String::with_capacity(prefix.len() + SEP.len() + tail.len());
        out.push_str(prefix);
        out.push_str(SEP);
        out.push_str(tail);
        (out, true)
    } else {
        let eff_win = win_budget.saturating_sub(3);
        let end = (raw_start + eff_win).min(total);
        let mid = slice_chars(line, raw_start, end);
        let mut out = String::with_capacity(prefix.len() + SEP.len() + mid.len() + 3);
        out.push_str(prefix);
        out.push_str(SEP);
        out.push_str(mid);
        out.push_str("...");
        (out, true)
    }
}

/// Match-centered sub-line windowing for a 0-based character offset `col_char`.
pub fn window_around_match(line: &str, col_char: usize, cap: usize) -> String {
    window_around_match_flagged(line, col_char, cap).0
}

/// Match-centered sub-line windowing for a raw UTF-8 byte offset `byte_offset`.
pub fn window_around_match_byte(line: &str, byte_offset: usize, cap: usize) -> String {
    let col_char = byte_offset_to_char(line, byte_offset);
    window_around_match(line, col_char, cap)
}

/// Formats a column-0 plain-text line using `N~ ` when windowed and `N: ` when unmodified
/// (compatible with Fable/Wave-18 column-0 codec).
pub fn format_windowed_line(line_no: u64, line: &str, col_char: usize, cap: usize) -> String {
    let (text, windowed) = window_around_match_flagged(line, col_char, cap);
    if windowed {
        format!("{line_no}~ {text}")
    } else {
        format!("{line_no}: {text}")
    }
}

fn find_match_byte_on_line(line: &str, reported_text: &str, opts: &GrepOpts) -> Option<usize> {
    let ignore_case = match opts.case {
        "insensitive" => true,
        "sensitive" => false,
        _ => !opts
            .pattern
            .iter()
            .chain(&opts.patterns)
            .any(|p| p.chars().any(char::is_uppercase)),
    };
    let lower_line = ignore_case.then(|| line.to_lowercase());
    let mut needles: Vec<&str> = Vec::new();
    for p in &opts.patterns {
        if !p.is_empty() {
            needles.push(p.as_str());
        }
    }
    if let Some(p) = opts.pattern.as_deref().filter(|p| !p.is_empty()) {
        if opts.mode == "regex" {
            for branch in p.split('|') {
                let clean = branch.trim_matches(|c| matches!(c, '^' | '$'));
                if clean.len() >= 2 && clean.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    needles.push(clean);
                }
            }
        } else {
            needles.push(p);
        }
    }
    for needle in needles {
        if ignore_case {
            if let Some(ref ll) = lower_line
                && let Some(pos) = ll.find(&needle.to_lowercase())
            {
                return Some(pos);
            }
        } else if let Some(pos) = line.find(needle) {
            return Some(pos);
        }
    }
    // Fallback: locate the core of Stage-2's centered snippet on the original line.
    let core = reported_text.trim_matches('.');
    if !core.is_empty()
        && let Some(pos) = line.find(core)
    {
        return Some(pos + core.len() / 2);
    }
    None
}

const MAX_OVERFLOW_LINE_CAP: usize = 480;
const MAX_RESPONSE_OVERFLOW_BYTES: usize = 4_096;

/// Compacts `/* ... */` block comments to `/*...*/` and shortens trailing `// ...` comments to
/// `/*...*/` when a line overflows `cap`, preserving non-comment code tokens intact.
fn collapse_comments_for_budget(line: &str, cap: usize) -> String {
    if line.chars().count() <= cap {
        return line.to_owned();
    }
    let b = line.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<(u8, bool)> = None;
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut line_comment_start: Option<usize> = None;

    while i < b.len() {
        let ch = b[i];
        if let Some((q, esc)) = quote {
            if esc {
                quote = Some((q, false));
            } else if ch == b'\\' {
                quote = Some((q, true));
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == b'"' || ch == b'`' {
            quote = Some((ch, false));
            i += 1;
            continue;
        }
        if ch == b'/' && b.get(i + 1) == Some(&b'/') {
            line_comment_start = Some(i);
            break;
        }
        if ch == b'/' && b.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i < b.len() && depth > 0 {
                if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth == 0 && i - start > 7 {
                spans.push((start, i));
            }
            continue;
        }
        i += 1;
    }

    let mut candidate = if spans.is_empty() {
        line.to_owned()
    } else {
        let mut out = String::with_capacity(line.len());
        let mut cursor = 0usize;
        for &(s, e) in &spans {
            out.push_str(&line[cursor..s]);
            out.push_str("/*...*/");
            cursor = e;
        }
        out.push_str(&line[cursor..]);
        out
    };
    if candidate.chars().count() <= cap {
        return candidate;
    }
    if line_comment_start.is_some() {
        let cb = candidate.as_bytes();
        let mut j = 0usize;
        let mut q2: Option<(u8, bool)> = None;
        while j < cb.len() {
            let c = cb[j];
            if let Some((q, esc)) = q2 {
                if esc {
                    q2 = Some((q, false));
                } else if c == b'\\' {
                    q2 = Some((q, true));
                } else if c == q {
                    q2 = None;
                }
                j += 1;
                continue;
            }
            if c == b'"' || c == b'`' {
                q2 = Some((c, false));
                j += 1;
                continue;
            }
            if c == b'/' && cb.get(j + 1) == Some(&b'/') {
                candidate.truncate(j);
                candidate.push_str("/*...*/");
                break;
            }
            j += 1;
        }
    }
    candidate
}

/// Upgrades Stage-2 clipped (`"..."`) or over-cap match lines in an agent grep reply, granting
/// a `4 KB` per-response overflow allowance (`<= 480` cols) and `/*...*/` comment compaction
/// before code truncation, then windows remaining `> 480`-col lines around the match.
pub fn window_agent_long_lines(reply: &mut Value, opts: &GrepOpts, cap: usize) {
    if windowing_disabled()
        || !opts.agent
        || opts.output != Output::Matches
        || opts.only_matching
        || opts.invert
    {
        return;
    }
    let Some(base) = reply["b"]
        .as_str()
        .map(|b| client::strip_verbatim_prefix(PathBuf::from(b)))
    else {
        return;
    };
    let Some(files) = reply.get_mut("f").and_then(Value::as_array_mut) else {
        return;
    };
    let allow_overflow = opts.max_columns.is_none();
    let mut overflow_remaining = if allow_overflow {
        MAX_RESPONSE_OVERFLOW_BYTES
    } else {
        0
    };
    let tail_clip_floor = cap.saturating_sub(6);
    let mut files_read = 0usize;
    for tuple in files.iter_mut() {
        if files_read >= MAX_WINDOW_FILES {
            break;
        }
        let Some(parts) = tuple.as_array_mut() else {
            continue;
        };
        if parts.len() < 3 {
            continue;
        }
        let Some(rel) = parts[0].as_str().map(str::to_owned) else {
            continue;
        };
        let Some(entries) = parts[2].as_array_mut() else {
            continue;
        };
        // Fast scan: check if any match entry needs overflow restoration or prefix windowing.
        let needs_window = entries.iter().any(|e| {
            e.as_str().is_some_and(|s| {
                crate::grep::agent_line_number(s).is_some_and(|(_, is_match)| is_match)
                    && s.split_once(':').is_some_and(|(_, txt)| {
                        txt != "<redacted-secret-file>"
                            && crate::grep::strip_col_tag(txt).0.is_none()
                            && ((allow_overflow && txt.contains(" ... "))
                                || (!txt.contains(" ... ")
                                    && (txt.starts_with("...")
                                        || (allow_overflow
                                            && txt.ends_with("...")
                                            && txt.chars().count() >= tail_clip_floor)
                                        || txt.chars().count() > cap)))
                    })
            })
        });
        if !needs_window {
            continue;
        }
        let path = base.join(&rel);
        if !opts.include_secrets()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(tier0::is_secret_file)
        {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_WINDOW_FILE_BYTES {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        files_read += 1;
        if bytes[..bytes.len().min(8_192)].contains(&0) {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        let body = text.strip_suffix('\n').unwrap_or(&text);
        let lines: Vec<&str> = body
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();
        let opt_matcher = tier0::Matcher::new(opts).ok();
        let per_line_cap = if opts.per_file.is_none() && !opts.quiet {
            16usize
        } else {
            (opts.per_file.unwrap_or(3) as usize).clamp(1, 16)
        };

        let mut updated_entries: Vec<Value> = Vec::with_capacity(entries.len());
        for entry in entries.drain(..) {
            let Some(s) = entry.as_str() else {
                updated_entries.push(entry);
                continue;
            };
            let Some((line_no, true)) = crate::grep::agent_line_number(s) else {
                updated_entries.push(entry);
                continue;
            };
            let Some((_, reported)) = s.split_once(':') else {
                updated_entries.push(entry);
                continue;
            };
            if crate::grep::strip_col_tag(reported).0.is_some() {
                updated_entries.push(entry);
                continue;
            }
            let looks_tail_clipped = allow_overflow
                && reported.ends_with("...")
                && reported.chars().count() >= tail_clip_floor;
            let looks_tier0_windowed = allow_overflow && reported.contains(" ... ");
            if reported == "<redacted-secret-file>"
                || (!looks_tier0_windowed && reported.contains(" ... "))
                || (!reported.starts_with("...")
                    && !looks_tail_clipped
                    && !looks_tier0_windowed
                    && reported.chars().count() <= cap)
            {
                updated_entries.push(entry);
                continue;
            }
            let Some(&actual) = (line_no as usize)
                .checked_sub(1)
                .and_then(|idx| lines.get(idx))
            else {
                updated_entries.push(entry);
                continue;
            };
            let cleaned = format::agent_clean(&actual.replace('\t', "    "));
            let cleaned_chars = cleaned.chars().count();
            if cleaned_chars <= cap {
                if reported != cleaned {
                    updated_entries.push(Value::String(format!("{line_no}:{cleaned}")));
                } else {
                    updated_entries.push(entry);
                }
                continue;
            }
            if allow_overflow && cleaned_chars <= MAX_OVERFLOW_LINE_CAP {
                let extra = cleaned.len().saturating_sub(reported.len());
                if extra <= overflow_remaining {
                    overflow_remaining -= extra;
                    updated_entries.push(Value::String(format!("{line_no}:{cleaned}")));
                    continue;
                }
            }
            let eff_cap = if allow_overflow && overflow_remaining > 0 {
                MAX_OVERFLOW_LINE_CAP
            } else {
                cap
            };
            let compacted = collapse_comments_for_budget(&cleaned, eff_cap);
            let comp_chars = compacted.chars().count();
            if comp_chars <= eff_cap {
                let extra = compacted.len().saturating_sub(reported.len());
                if comp_chars <= cap || extra <= overflow_remaining {
                    overflow_remaining = overflow_remaining.saturating_sub(extra);
                    updated_entries.push(Value::String(format!("{line_no}:{compacted}")));
                    continue;
                }
            }
            let target = if comp_chars <= cleaned_chars {
                compacted.as_str()
            } else {
                cleaned.as_str()
            };
            // On ultra-long lines (> 480 chars), extract all separated match windows up to
            // `per_line_cap` so minified single-line JSON bundles never drop deep matches (#138).
            if let Some(ref m) = opt_matcher {
                let mut spans: Vec<(usize, usize)> = Vec::new();
                let mut from = 0usize;
                let mut cover_end = 0usize;
                while spans.len() < per_line_cap && from < target.len() {
                    let Some((ms, me)) = m.find_at(target, from) else {
                        break;
                    };
                    if ms >= target.len() {
                        break;
                    }
                    let me = me.min(target.len());
                    if spans.is_empty() || me > cover_end {
                        spans.push((ms, me));
                        cover_end = me.saturating_add(cap / 2);
                    }
                    let mut next = me.max(ms + 1);
                    while next < target.len() && !target.is_char_boundary(next) {
                        next += 1;
                    }
                    from = next;
                }
                if spans.len() > 1
                    && (opts.explicit_agent || opts.auto_agent || opts.toon)
                    && target.len() > 512
                {
                    for (ms, _) in spans {
                        let col1 = ms + 1;
                        let tag = format!("[col={col1}] ");
                        let sub_cap = cap.saturating_sub(tag.chars().count()).max(16);
                        let windowed = window_around_match_byte(target, ms, sub_cap);
                        updated_entries.push(Value::String(format!("{line_no}:{tag}{windowed}")));
                    }
                    continue;
                }
                if let Some(&(ms, _)) = spans.first() {
                    if ms + 1 > MAX_OVERFLOW_LINE_CAP {
                        let tag = format!("[col={}] ", ms + 1);
                        let sub_cap = cap.saturating_sub(tag.chars().count()).max(16);
                        let windowed = window_around_match_byte(target, ms, sub_cap);
                        updated_entries.push(Value::String(format!("{line_no}:{tag}{windowed}")));
                    } else if !looks_tier0_windowed || comp_chars != cleaned_chars {
                        let windowed = window_around_match_byte(target, ms, cap);
                        updated_entries.push(Value::String(format!("{line_no}:{windowed}")));
                    } else {
                        updated_entries.push(entry);
                    }
                    continue;
                }
            }
            if looks_tier0_windowed && comp_chars == cleaned_chars {
                updated_entries.push(entry);
                continue;
            }
            let Some(byte_pos) = find_match_byte_on_line(&compacted, reported, opts)
                .or_else(|| find_match_byte_on_line(&cleaned, reported, opts))
            else {
                updated_entries.push(entry);
                continue;
            };
            if byte_pos + 1 > MAX_OVERFLOW_LINE_CAP {
                let tag = format!("[col={}] ", byte_pos + 1);
                let sub_cap = cap.saturating_sub(tag.chars().count()).max(16);
                let windowed = window_around_match_byte(target, byte_pos, sub_cap);
                updated_entries.push(Value::String(format!("{line_no}:{tag}{windowed}")));
            } else {
                let windowed = window_around_match_byte(target, byte_pos, cap);
                updated_entries.push(Value::String(format!("{line_no}:{windowed}")));
            }
        }
        *entries = updated_entries;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_line_is_unmodified() {
        let line = "pub fn verify(root: &[u8; 32]) -> bool { true }";
        let (out, windowed) = window_around_match_flagged(line, 7, 160);
        assert_eq!(out, line);
        assert!(!windowed);
        assert_eq!(
            format_windowed_line(12, line, 7, 160),
            format!("12: {line}")
        );
    }

    #[test]
    fn long_line_match_past_col_200_preserves_prefix_and_call_args() {
        let prefix = "    pub fn dispatch_audit_batch(";
        let filler = "a: usize, b: usize, c: usize, d: usize, ".repeat(5);
        let call = "let ok = verify_quantum_merkle_proof(root, payload, 0x7F4A7C159E3779B9);";
        let tail = " return ok; }";
        let line = format!("{prefix}{filler}{call}{tail}");
        let byte_pos = line.find("verify_quantum_merkle_proof").unwrap();
        let col_char = byte_offset_to_char(&line, byte_pos);
        assert!(col_char > 200, "col_char={col_char}");

        let (out, windowed) = window_around_match_flagged(&line, col_char, 160);
        assert!(windowed);
        assert!(out.chars().count() <= 160, "len={}", out.chars().count());
        assert!(out.starts_with(prefix), "prefix lost: {out}");
        assert!(out.contains(" ... "), "missing separator: {out}");
        assert!(
            out.contains("verify_quantum_merkle_proof(root, payload, 0x7F4A7C159E3779B9)"),
            "call args lost: {out}"
        );
        let formatted = format_windowed_line(44, &line, col_char, 160);
        assert!(
            formatted.starts_with("44~ "),
            "expected 44~ prefix: {formatted}"
        );
    }

    #[test]
    fn multibyte_utf8_never_panics_or_splits_codepoints() {
        let line = format!(
            "fn 処理_🚀_header(x: &str) {{ {} target_fn(引数, 0xCAFEBABE); {} }}",
            "é🚀漢".repeat(70),
            "ü🎉語".repeat(40)
        );
        let byte_pos = line.find("target_fn").unwrap();
        // Test exact byte offset AND intentionally misaligned mid-codepoint offsets.
        for offset in [
            byte_pos,
            byte_pos.saturating_sub(1),
            byte_pos + 1,
            line.len() + 50,
        ] {
            let out = window_around_match_byte(&line, offset, 160);
            assert!(out.chars().count() <= 160);
            assert!(out.starts_with("fn 処理_🚀_header("), "{out}");
        }
        let out = window_around_match_byte(&line, byte_pos, 160);
        assert!(out.contains("target_fn(引数, 0xCAFEBABE)"), "{out}");
    }

    #[test]
    fn overflow_budget_unclips_240_col_lines_and_compacts_comments_before_code() {
        let dir = env::temp_dir().join(format!("hd-skel-ovf-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let line_240 = format!(
            "pub fn check_epoch(root: &[u8; 32], {}) {{ verify_quantum_checkpoint(root, 0xD1B54A32D192ED03); }}",
            "arg_val: u64, ".repeat(9)
        );
        assert!(line_240.chars().count() > 200 && line_240.chars().count() < 260);
        let comment_heavy = format!(
            "/* {} */ pub fn comment_heavy_fn() {{ verify_quantum_checkpoint(&root, 0x11); }}",
            "leading comment padding ".repeat(18)
        );
        assert!(comment_heavy.chars().count() > 480);
        fs::write(
            dir.join("wide.rs"),
            format!("{line_240}\n{comment_heavy}\n"),
        )
        .unwrap();

        let opts = crate::grep::parse_grep_args(&["-a".into(), "verify_quantum_checkpoint".into()])
            .unwrap()
            .unwrap();
        let clipped_preview = format!("{}...", line_240.chars().take(157).collect::<String>());
        let comment_preview = format!("...{}", &comment_heavy[comment_heavy.len() - 157..]);
        let mut reply = serde_json::json!({
            "b": dir.to_string_lossy(),
            "m": 2,
            "f": [[
                "wide.rs",
                2,
                [format!("1:{clipped_preview}"), format!("2:{comment_preview}")]
            ]]
        });
        window_agent_long_lines(&mut reply, &opts, 160);
        let rows = reply["f"][0][2].as_array().unwrap();
        assert_eq!(rows[0].as_str().unwrap(), format!("1:{line_240}"));
        assert!(rows[1].as_str().unwrap().contains("/*...*/"));
        assert!(
            rows[1]
                .as_str()
                .unwrap()
                .contains("pub fn comment_heavy_fn() { verify_quantum_checkpoint(&root, 0x11); }")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn match_near_start_clips_only_right_side() {
        let line = format!("pub fn alpha() {{ let x = \"{}\"; }}", "z".repeat(250));
        let (out, windowed) = window_around_match_flagged(&line, 7, 160);
        assert!(windowed);
        assert!(out.starts_with("pub fn alpha()"));
        assert!(out.ends_with("..."));
        assert!(!out.contains(" ... "));
        assert_eq!(out.chars().count(), 160);
    }

    #[test]
    fn parse_map_args_clamps_depth_and_max_entries() {
        let opts = parse_map_args(&[
            "--depth".into(),
            "99".into(),
            "--max-entries=999".into(),
            "-j".into(),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(opts.depth, MAX_DEPTH);
        assert_eq!(opts.max_entries, MAX_ENTRIES_CAP);
        assert!(opts.explicit_max_entries);
        assert!(opts.json);
        assert!(parse_map_args(&["--help".into()]).unwrap().is_none());
    }
}
