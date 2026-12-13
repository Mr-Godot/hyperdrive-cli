//! Tier 0: a direct, in-process walk and scan for `hyp grep` when the helper cannot answer
//! (a scope outside every indexed root, an excluded or unindexed folder, no daemon at all, or
//! a helper that predates the grep v2 options).
//!
//! It mirrors the helper's rules so the answer has the same shape and the same safety: dot
//! names and build folders are skipped unless asked for (or named in the scope), binary files
//! (a NUL in the first 8 KiB, or a binary extension) are skipped unless `--binary`, files over
//! 4 MiB are skipped (`--max-filesize`, at most 64 MiB), and in `--agent` mode the lines of
//! credential files are never printed. Symlinks are never followed. The reply is a helper-shaped
//! JSON value (full or agent), so every output format works unchanged.

use crate::format;
use crate::grep::{GrepOpts, Output, context_pair};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

const DEFAULT_MAX_FILESIZE: u64 = 4 * 1024 * 1024;
const MAX_FILESIZE: u64 = 64 * 1024 * 1024;
const MAX_CANDIDATES: usize = 250_000;
const TIME_BUDGET: Duration = Duration::from_secs(10);
const MAX_DEPTH: usize = 256;
const PROBE: usize = 8_192;
const DEFAULT_MAX_FILES: u64 = 50;
const DEFAULT_PER_FILE: u64 = 10;
const DEFAULT_LINE_CHARS: u64 = 200;
const AGENT_MAX_FILES: u64 = 25;
const AGENT_PER_FILE: u64 = 3;
const AGENT_SINGLE_FILE_PER_FILE: u64 = 25;
const AGENT_LINE_CHARS: u64 = 160;
const AGENT_TOKEN_BUDGET: u64 = 1_500;
/// The agent line of a credential file (same text as the helper).
pub const REDACTED: &str = "<redacted-secret-file>";

/// Build, cache and VCS folders the helper skips below a search root.
pub(crate) const ARTIFACT_FOLDERS: &[&str] = &[
    "target",
    "dist",
    "build",
    "out",
    "__pycache__",
    "venv",
    ".venv",
    "vendor",
    "Pods",
    "DerivedData",
    "coverage",
    "node_modules",
    ".git",
    ".hg",
    ".svn",
    ".next",
    ".nuxt",
    ".gradle",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".cache",
];

/// Extensions never opened unless `--binary` or named with `-e`.
const BINARY_EXTENSIONS: &[&str] = &[
    "png",
    "jpg",
    "jpeg",
    "gif",
    "bmp",
    "tif",
    "tiff",
    "webp",
    "heic",
    "heif",
    "ico",
    "icns",
    "psd",
    "ai",
    "raw",
    "cr2",
    "nef",
    "dng",
    "avif",
    "jxl",
    "xcf",
    "sketch",
    "fig",
    "mp3",
    "wav",
    "flac",
    "aac",
    "ogg",
    "opus",
    "m4a",
    "aiff",
    "wma",
    "mp4",
    "m4v",
    "mov",
    "avi",
    "mkv",
    "webm",
    "wmv",
    "flv",
    "mpg",
    "mpeg",
    "3gp",
    "zip",
    "gz",
    "tgz",
    "bz2",
    "xz",
    "zst",
    "lz4",
    "7z",
    "rar",
    "tar",
    "jar",
    "war",
    "ear",
    "dmg",
    "iso",
    "img",
    "pkg",
    "deb",
    "rpm",
    "apk",
    "ipa",
    "xip",
    "cab",
    "msi",
    "appx",
    "vhd",
    "vhdx",
    "vmdk",
    "qcow2",
    "o",
    "a",
    "so",
    "dylib",
    "dll",
    "exe",
    "lib",
    "obj",
    "pdb",
    "class",
    "pyc",
    "pyo",
    "wasm",
    "rlib",
    "rmeta",
    "bin",
    "elf",
    "dsym",
    "node",
    "beam",
    "dex",
    "ko",
    "sqlite",
    "sqlite3",
    "db",
    "db3",
    "duckdb",
    "mdb",
    "accdb",
    "parquet",
    "arrow",
    "feather",
    "avro",
    "orc",
    "npy",
    "npz",
    "pkl",
    "pickle",
    "h5",
    "hdf5",
    "mat",
    "sav",
    "dat",
    "realm",
    "lmdb",
    "ldb",
    "wal",
    "ttf",
    "otf",
    "woff",
    "woff2",
    "eot",
    "ttc",
    "pdf",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "ppt",
    "pptx",
    "odt",
    "ods",
    "odp",
    "pages",
    "numbers",
    "epub",
    "mobi",
    "rtfd",
    "safetensors",
    "gguf",
    "ggml",
    "onnx",
    "pt",
    "pth",
    "ckpt",
    "tflite",
    "mlmodel",
    "pb",
    "caffemodel",
];

/// Generated files an agent search skips unless named or `--include-artifacts`.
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
const MINIFIED_SUFFIXES: &[&str] = &[".min.js", ".min.css", ".bundle.js", ".map", ".min.mjs"];

/// Whether a file name holds credentials: `.env` and `.env.*` (not `.example`, `.sample`,
/// `.template`, `.dist`), SSH keys, `*.pem`, `*.key` and other key stores, and any name with
/// `credential` or `secret` in it. Its lines never appear in an agent reply.
pub fn is_secret_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == ".env" {
        return true;
    }
    if let Some(rest) = lower.strip_prefix(".env.") {
        return !matches!(rest, "example" | "sample" | "template" | "dist");
    }
    const EXACT: &[&str] = &[
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        ".npmrc",
        ".netrc",
        "_netrc",
        ".pypirc",
        ".git-credentials",
        ".pgpass",
        ".htpasswd",
    ];
    const EXTS: &[&str] = &[
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".keystore",
        ".jks",
        ".asc",
        ".gpg",
    ];
    EXACT.contains(&lower.as_str())
        || EXTS
            .iter()
            .any(|ext| lower.len() > ext.len() && lower.ends_with(ext))
        || lower.contains("credential")
        || lower.contains("secret")
}

/// Whether a pattern has an uppercase letter; in a regex a letter after `\` is a class.
pub(crate) fn has_uppercase(pattern: &str, regex: bool) -> bool {
    let mut escaped = false;
    for c in pattern.chars() {
        if regex && escaped {
            escaped = false;
            continue;
        }
        if regex && c == '\\' {
            escaped = true;
            continue;
        }
        if c.is_uppercase() {
            return true;
        }
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

enum Kind {
    /// Literal needles, ASCII case-folded when `fold`.
    Literal {
        needles: Vec<Vec<u8>>,
        fold: bool,
    },
    /// `-x` literal: the line equals a needle.
    WholeLine {
        needles: Vec<Vec<u8>>,
        fold: bool,
    },
    Regex(regex_lite::Regex),
}

/// The Tier 0 matcher: the helper's modes and case rules over one line at a time.
pub struct Matcher {
    kind: Kind,
    symbol: bool,
}

impl Matcher {
    pub fn new(o: &GrepOpts) -> Result<Self, String> {
        let patterns: Vec<&str> = match &o.pattern {
            Some(p) => vec![p.as_str()],
            None => o.patterns.iter().map(String::as_str).collect(),
        };
        if patterns.is_empty() || patterns.iter().any(|p| p.is_empty()) {
            return Err("empty pattern".into());
        }
        let regex = o.mode == "regex";
        let insensitive = match o.case {
            "sensitive" => false,
            "insensitive" => true,
            _ => !patterns.iter().any(|p| has_uppercase(p, regex)),
        };
        let symbol = o.mode == "symbol" && !o.line_regexp;
        let ascii = patterns.iter().all(|p| p.is_ascii());
        let build = |body: String| -> Result<Kind, String> {
            let anchored = if o.line_regexp {
                format!("^(?:{body})$")
            } else {
                body
            };
            regex_lite::RegexBuilder::new(&anchored)
                .case_insensitive(insensitive)
                .size_limit(2 << 20)
                .build()
                .map(Kind::Regex)
                .map_err(|e| format!("invalid regex: {}", first_line(&e.to_string())))
        };
        let kind = if regex {
            build(patterns[0].to_owned())?
        } else if insensitive && !ascii {
            // Non-ASCII text without case: the regex engine folds it.
            build(
                patterns
                    .iter()
                    .map(|p| regex_lite::escape(p))
                    .collect::<Vec<_>>()
                    .join("|"),
            )?
        } else {
            let needles = patterns
                .iter()
                .map(|p| {
                    if insensitive {
                        p.as_bytes().to_ascii_lowercase()
                    } else {
                        p.as_bytes().to_vec()
                    }
                })
                .collect();
            if o.line_regexp {
                Kind::WholeLine {
                    needles,
                    fold: insensitive,
                }
            } else {
                Kind::Literal {
                    needles,
                    fold: insensitive,
                }
            }
        };
        Ok(Self { kind, symbol })
    }

    /// The first match in `line` (no line terminator) at or after byte `from`.
    pub fn find_at(&self, line: &str, from: usize) -> Option<(usize, usize)> {
        let hay = line.as_bytes();
        let mut at = from;
        loop {
            let (start, end) = self.raw_find(line, at)?;
            if !self.symbol
                || ((start == 0 || !is_ident_byte(hay[start - 1]))
                    && (end >= hay.len() || !is_ident_byte(hay[end])))
            {
                return Some((start, end));
            }
            at = start + 1;
            while at < hay.len() && !line.is_char_boundary(at) {
                at += 1;
            }
            if at > hay.len() {
                return None;
            }
        }
    }

    fn raw_find(&self, line: &str, from: usize) -> Option<(usize, usize)> {
        let hay = line.as_bytes();
        if from > hay.len() {
            return None;
        }
        match &self.kind {
            Kind::Regex(re) => re.find_at(line, from).map(|m| (m.start(), m.end())),
            Kind::WholeLine { needles, fold } => {
                if from > 0 {
                    return None;
                }
                needles
                    .iter()
                    .any(|n| {
                        if *fold {
                            hay.eq_ignore_ascii_case(n)
                        } else {
                            hay == n.as_slice()
                        }
                    })
                    .then_some((0, hay.len()))
            }
            Kind::Literal { needles, fold } => needles
                .iter()
                .filter_map(|n| {
                    find_bytes(&hay[from..], n, *fold).map(|s| (from + s, from + s + n.len()))
                })
                .min_by_key(|&(s, e)| (s, std::cmp::Reverse(e))),
        }
    }
}

/// The first offset of `needle` in `hay`; `needle` is already lowercase when `fold`.
fn find_bytes(hay: &[u8], needle: &[u8], fold: bool) -> Option<usize> {
    let n = needle.len();
    if n == 0 || hay.len() < n {
        return None;
    }
    let first = needle[0];
    let alt = if fold {
        first.to_ascii_uppercase()
    } else {
        first
    };
    let last = hay.len() - n;
    let mut i = 0;
    while i <= last {
        let b = hay[i];
        if (b == first || b == alt)
            && (if fold {
                hay[i..i + n].eq_ignore_ascii_case(needle)
            } else {
                &hay[i..i + n] == needle
            })
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or(text)
}

/// One selected line (or one `-o` match).
struct Hit {
    line: u64,
    col: u64,
    text: String,
    before: Vec<String>,
    after: Vec<String>,
}

struct FileResult {
    path: PathBuf,
    size: u64,
    mtime: Option<i64>,
    count: u64,
    hits: Vec<Hit>,
    redacted: bool,
}

/// The settings that shape one Tier 0 run.
struct Plan<'a> {
    o: &'a GrepOpts,
    matcher: Matcher,
    scope: &'a Path,
    show_hidden: bool,
    hidden_only: bool,
    include_artifacts: bool,
    max_size: u64,
    max_files: u64,
    per_file: u64,
    max_chars: usize,
    before: u64,
    after: u64,
    redact: bool,
    names_named: bool,
    lower_exts: Vec<String>,
}

fn scope_is_inside_artifact_dir(scope: &Path) -> bool {
    if scope
        .file_name()
        .map(|n| n.to_string_lossy())
        .is_some_and(|name| {
            ARTIFACT_FOLDERS
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&name))
        })
    {
        return true;
    }
    let mut cur = scope;
    for depth in 0..=4 {
        if cur.join("CACHEDIR.TAG").is_file() {
            return true;
        }
        if depth > 0
            && cur
                .file_name()
                .map(|n| n.to_string_lossy())
                .is_some_and(|name| {
                    name.eq_ignore_ascii_case("target")
                        || name.eq_ignore_ascii_case("node_modules")
                        || name.eq_ignore_ascii_case("DerivedData")
                })
        {
            return true;
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    false
}

#[derive(Default)]
struct Counters {
    candidates: usize,
    scanned: u64,
    skipped_binary: u64,
    skipped_large: u64,
    skipped_unreadable: u64,
    skipped_artifact_dirs: u64,
    skipped_artifact_files: u64,
    skipped_hidden: u64,
    bytes_read: u64,
    total_files: u64,
    total_matches: u64,
    matched_seen: u64,
    stopped: bool,
    files: Vec<FileResult>,
    more_after_page: bool,
}

/// Searches `scope` (a folder or one file) directly and returns a helper-shaped reply.
pub fn search(o: &GrepOpts, scope: &Path) -> Result<Value, String> {
    search_with(o, scope, false)
}

/// Searches only hidden dotfiles and dot-directories below `scope` directly.
pub(crate) fn search_hidden_only(o: &GrepOpts, scope: &Path) -> Result<Value, String> {
    search_with(o, scope, true)
}

fn search_with(o: &GrepOpts, scope: &Path, hidden_only: bool) -> Result<Value, String> {
    let started = Instant::now();
    let matcher = Matcher::new(o)?;
    let meta = fs::symlink_metadata(scope)
        .map_err(|e| format!("cannot read '{}': {e}", scope.display()))?;
    let (before, after) = context_pair(o);
    let plan = Plan {
        o,
        matcher,
        scope,
        show_hidden: hidden_only || o.hidden || crate::path_contains_dot_component(scope),
        hidden_only,
        include_artifacts: o.include_artifacts || scope_is_inside_artifact_dir(scope),
        max_size: o
            .size_max
            .unwrap_or(DEFAULT_MAX_FILESIZE)
            .clamp(1, MAX_FILESIZE),
        max_files: if o.quiet && !o.json && !o.agent {
            1
        } else {
            o.limit.unwrap_or(if o.agent {
                AGENT_MAX_FILES
            } else {
                DEFAULT_MAX_FILES
            })
        },
        per_file: o.per_file.unwrap_or(if o.agent {
            if meta.is_file() && !o.quiet {
                AGENT_SINGLE_FILE_PER_FILE
            } else {
                AGENT_PER_FILE
            }
        } else {
            DEFAULT_PER_FILE
        }),
        max_chars: o.max_columns.unwrap_or(if o.agent {
            AGENT_LINE_CHARS
        } else {
            DEFAULT_LINE_CHARS
        }) as usize,
        before: if o.only_matching { 0 } else { before },
        after: if o.only_matching { 0 } else { after },
        redact: o.agent,
        names_named: !o.globs.is_empty() || !o.name_is.is_empty(),
        lower_exts: o.exts.iter().map(|e| e.to_ascii_lowercase()).collect(),
    };
    let budget = if hidden_only {
        Duration::from_millis(500)
    } else {
        TIME_BUDGET
    };
    let deadline = started + budget;
    let mut c = Counters::default();
    if meta.is_file() {
        // A file named on the command line is searched whatever its name.
        if !hidden_only {
            visit_file(&plan, &mut c, scope, &meta, true);
        }
    } else if meta.is_dir() {
        walk(&plan, &mut c, scope, 0, false, deadline);
    }
    let took_us = started.elapsed().as_micros() as u64;
    Ok(if o.agent {
        agent_reply(&plan, &c, took_us)
    } else {
        full_reply(&plan, &c, took_us)
    })
}

fn walk(
    plan: &Plan<'_>,
    c: &mut Counters,
    dir: &Path,
    depth: usize,
    in_hidden_dir: bool,
    deadline: Instant,
) {
    if c.stopped || depth > MAX_DEPTH {
        return;
    }
    let Ok(read) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<(std::ffi::OsString, fs::FileType)> = read
        .filter_map(Result::ok)
        .filter_map(|e| e.file_type().ok().map(|t| (e.file_name(), t)))
        .collect();
    if depth > 0
        && !plan.include_artifacts
        && entries
            .iter()
            .any(|(name, kind)| kind.is_file() && name.eq_ignore_ascii_case("CACHEDIR.TAG"))
    {
        c.skipped_artifact_dirs += 1;
        return;
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, kind) in entries {
        if c.stopped {
            return;
        }
        if Instant::now() >= deadline || c.candidates >= MAX_CANDIDATES {
            c.stopped = true;
            return;
        }
        let name_str = name.to_string_lossy();
        let path = dir.join(&name);
        if kind.is_dir() {
            if keep_dir(plan, c, &name_str, &path) {
                let child_hidden = in_hidden_dir || name_str.starts_with('.');
                walk(plan, c, &path, depth + 1, child_hidden, deadline);
            }
        } else if kind.is_file() {
            let is_hidden = in_hidden_dir || name_str.starts_with('.');
            if is_hidden && !plan.show_hidden {
                c.skipped_hidden += 1;
                continue;
            }
            if plan.hidden_only && !is_hidden {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(&path) {
                visit_file(plan, c, &path, &meta, false);
            }
        }
    }
}

/// Whether to descend into `path` (a folder below the scope).
fn keep_dir(plan: &Plan<'_>, c: &mut Counters, name: &str, path: &Path) -> bool {
    if !plan.include_artifacts && ARTIFACT_FOLDERS.contains(&name) {
        c.skipped_artifact_dirs += 1;
        return false;
    }
    if name.starts_with('.') && !plan.show_hidden {
        c.skipped_hidden += 1;
        return false;
    }
    if plan.o.exclude.iter().any(|w| name.eq_ignore_ascii_case(w)) {
        return false;
    }
    let rel = rel_path(path, plan.scope);
    for g in &plan.o.not_globs {
        if let Some(dir_glob) = g.strip_suffix('/') {
            let dir_glob = dir_glob.strip_prefix("**/").unwrap_or(dir_glob);
            if dir_glob.contains('/') {
                if glob_match(dir_glob, &rel) {
                    return false;
                }
            } else if glob_match(dir_glob, name) {
                return false;
            }
        }
    }
    true
}

/// Applies the name, size and time filters, then scans the file.
fn visit_file(plan: &Plan<'_>, c: &mut Counters, path: &Path, meta: &fs::Metadata, explicit: bool) {
    let o = plan.o;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    if !explicit {
        let ext = lower
            .rsplit_once('.')
            .map(|(_, e)| e)
            .filter(|_| lower.contains('.'));
        if !plan.lower_exts.is_empty()
            && !ext.is_some_and(|e| plan.lower_exts.iter().any(|x| x == e))
        {
            return;
        }
        if !o.binary
            && let Some(e) = ext
            && BINARY_EXTENSIONS.contains(&e)
            && !plan.lower_exts.iter().any(|x| x == e)
        {
            return;
        }
        if o.agent
            && !o.include_artifacts
            && !plan.names_named
            && (LOCKFILES.iter().any(|l| l.eq_ignore_ascii_case(&name))
                || MINIFIED_SUFFIXES.iter().any(|s| lower.ends_with(s)))
        {
            c.skipped_artifact_files += 1;
            return;
        }
        if !o.name_is.is_empty() && !o.name_is.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
            return;
        }
        let rel = rel_path(path, plan.scope);
        let glob_hit = |g: &str| {
            if g.contains('/') {
                glob_match(g.trim_start_matches("**/"), &rel) || glob_match(g, &rel)
            } else {
                glob_match(g, &name)
            }
        };
        if !o.globs.is_empty() && !o.globs.iter().any(|g| glob_hit(g)) {
            return;
        }
        if o.not_globs.iter().any(|g| !g.ends_with('/') && glob_hit(g)) {
            return;
        }
        let lower_rel = rel.to_ascii_lowercase();
        if o.exclude.iter().any(|w| {
            let w = w.to_ascii_lowercase();
            lower.contains(&w) || lower_rel.split('/').any(|part| part == w)
        }) {
            return;
        }
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);
    if let Some(min) = o.mtime_min
        && mtime.is_none_or(|m| m < min)
    {
        return;
    }
    c.candidates += 1;
    let size = meta.len();
    if size == 0 || size > plan.max_size {
        c.skipped_large += 1;
        return;
    }
    let Some(text) = read_text(path, size, o.binary, c) else {
        return;
    };
    c.scanned += 1;
    c.bytes_read += size;
    let redacted = plan.redact && is_secret_file(&name);
    let (count, hits) = scan_text(plan, &text, redacted);
    let selected = if o.files_without_match {
        count == 0
    } else {
        count > 0
    };
    if !selected {
        return;
    }
    c.total_files += 1;
    c.total_matches += count;
    c.matched_seen += 1;
    if c.matched_seen <= o.offset.unwrap_or(0) {
        return;
    }
    if (c.files.len() as u64) < plan.max_files {
        c.files.push(FileResult {
            path: path.to_path_buf(),
            size,
            mtime,
            count,
            hits,
            redacted,
        });
        if o.quiet && !o.json && !o.agent {
            c.stopped = true;
        }
    } else {
        c.more_after_page = true;
    }
}

/// Reads a file as text: `None` for binary (a NUL in the first 8 KiB, unless `binary`) or an
/// unreadable file. UTF-16 with a byte order mark is transcoded.
fn read_text(path: &Path, size: u64, binary: bool, c: &mut Counters) -> Option<String> {
    let mut buf = Vec::with_capacity(size as usize + 1);
    let read = fs::File::open(path).and_then(|f| f.take(size + 1).read_to_end(&mut buf));
    if read.is_err() {
        c.skipped_unreadable += 1;
        return None;
    }
    if buf.starts_with(&[0xFF, 0xFE]) || buf.starts_with(&[0xFE, 0xFF]) {
        let big = buf[0] == 0xFE;
        let units = buf[2..].as_chunks::<2>().0.iter().map(|&pair| {
            if big {
                u16::from_be_bytes(pair)
            } else {
                u16::from_le_bytes(pair)
            }
        });
        return Some(
            char::decode_utf16(units)
                .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect(),
        );
    }
    if !binary && memchr_nul(&buf[..buf.len().min(PROBE)]) {
        c.skipped_binary += 1;
        return None;
    }
    Some(match String::from_utf8(buf) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    })
}

fn memchr_nul(bytes: &[u8]) -> bool {
    bytes.contains(&0)
}

/// Selects lines: returns the selected line count and the hits to show (none for a redacted
/// file, or in files/count output).
fn scan_text(plan: &Plan<'_>, text: &str, redacted: bool) -> (u64, Vec<Hit>) {
    let o = plan.o;
    let lines: Vec<&str> = {
        let body = text.strip_suffix('\n').unwrap_or(text);
        if text.is_empty() {
            Vec::new()
        } else {
            body.split('\n')
                .map(|l| l.strip_suffix('\r').unwrap_or(l))
                .collect()
        }
    };
    let want_lines = o.output == Output::Matches && !redacted && !o.files_without_match;
    let stop_at_first = o.output == Output::Files || o.files_without_match;
    let only = o.only_matching && !o.invert;
    let mut count = 0u64;
    let mut hits: Vec<Hit> = Vec::new();
    let mut last_emitted = 0u64;
    for (idx, line) in lines.iter().enumerate() {
        let first = plan.matcher.find_at(line, 0);
        if first.is_some() == o.invert {
            continue;
        }
        count += 1;
        if stop_at_first {
            break;
        }
        if !want_lines || hits.len() as u64 >= plan.per_file {
            continue;
        }
        let number = idx as u64 + 1;
        if only {
            let mut next = first;
            while let Some((s, e)) = next {
                if hits.len() as u64 >= plan.per_file || s >= line.len() {
                    break;
                }
                if e > s {
                    hits.push(Hit {
                        line: number,
                        col: s as u64 + 1,
                        text: clip(&line[s..e], 0, plan.max_chars),
                        before: Vec::new(),
                        after: Vec::new(),
                    });
                }
                let mut from = e.max(s + 1);
                while from < line.len() && !line.is_char_boundary(from) {
                    from += 1;
                }
                next = plan.matcher.find_at(line, from);
            }
            continue;
        }
        let from = (number.saturating_sub(plan.before))
            .max(last_emitted + 1)
            .max(1);
        let before: Vec<String> = (from..number)
            .map(|n| clip(lines[n as usize - 1], 0, plan.max_chars))
            .collect();
        let after_end = (number + plan.after).min(lines.len() as u64);
        let after: Vec<String> = (number + 1..=after_end)
            .map(|n| clip(lines[n as usize - 1], 0, plan.max_chars))
            .collect();
        last_emitted = after_end.max(number);
        let col = first.map_or(0, |(s, _)| s);
        hits.push(Hit {
            line: number,
            col: col as u64 + 1,
            text: clip(line, col, plan.max_chars),
            before,
            after,
        });
    }
    (count, hits)
}

/// `line` cut to at most `max` characters, keeping the byte offset `focus` in view, with
/// `...` on each cut side and control characters escaped.
fn clip(line: &str, focus: usize, max: usize) -> String {
    if !crate::skeleton_map::windowing_disabled() {
        return format::agent_clean(&crate::skeleton_map::window_around_match_byte(
            line, focus, max,
        ));
    }
    let total = line.chars().count();
    if total <= max {
        return format::agent_clean(line);
    }
    let focus_char = line[..focus.min(line.len())].chars().count();
    let keep = max.saturating_sub(6).max(1);
    let start = focus_char
        .saturating_sub(keep / 3)
        .min(total.saturating_sub(keep));
    let mut out = String::new();
    if start > 0 {
        out.push_str("...");
    }
    out.extend(line.chars().skip(start).take(keep));
    if start + keep < total {
        out.push_str("...");
    }
    format::agent_clean(&out)
}

/// `path` below `base` with `/` separators (the file name when `path == base`).
fn rel_path(path: &Path, base: &Path) -> String {
    match path.strip_prefix(base) {
        Ok(r) if r.as_os_str().is_empty() => path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        Ok(r) => r
            .components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/"),
        Err(_) => path.to_string_lossy().into_owned(),
    }
}

/// Case-insensitive glob: `*` (no `/`), `**` (any), `?`, `[abc]`, `[!a-z]`, `{a,b}`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    if let Some(open) = pattern.find('{')
        && let Some(close_rel) = pattern[open..].find('}')
    {
        let close = open + close_rel;
        let (head, tail) = (&pattern[..open], &pattern[close + 1..]);
        return pattern[open + 1..close]
            .split(',')
            .any(|alt| glob_match(&format!("{head}{alt}{tail}"), text));
    }
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    glob_rec(&p, &t)
}

fn glob_rec(p: &[char], t: &[char]) -> bool {
    match p.first() {
        None => t.is_empty(),
        Some('*') => {
            let double = p.get(1) == Some(&'*');
            let rest = if double { &p[2..] } else { &p[1..] };
            let rest = if double && rest.first() == Some(&'/') {
                // `**/x` also matches `x` at the top.
                if glob_rec(&rest[1..], t) {
                    return true;
                }
                rest
            } else {
                rest
            };
            for i in 0..=t.len() {
                if glob_rec(rest, &t[i..]) {
                    return true;
                }
                if i < t.len() && t[i] == '/' && !double {
                    return false;
                }
            }
            false
        }
        Some('?') => !t.is_empty() && t[0] != '/' && glob_rec(&p[1..], &t[1..]),
        Some('[') => {
            let Some(end) = p.iter().position(|&c| c == ']').filter(|&e| e > 1) else {
                return !t.is_empty() && t[0] == '[' && glob_rec(&p[1..], &t[1..]);
            };
            let Some(&ch) = t.first() else {
                return false;
            };
            let set = &p[1..end];
            let (negate, set) = match set.first() {
                Some('!') | Some('^') => (true, &set[1..]),
                _ => (false, set),
            };
            let mut hit = false;
            let mut i = 0;
            while i < set.len() {
                if i + 2 < set.len() && set[i + 1] == '-' {
                    hit |= set[i] <= ch && ch <= set[i + 2];
                    i += 3;
                } else {
                    hit |= set[i] == ch;
                    i += 1;
                }
            }
            hit != negate && glob_rec(&p[end + 1..], &t[1..])
        }
        Some(&c) => !t.is_empty() && t[0] == c && glob_rec(&p[1..], &t[1..]),
    }
}

fn path_string(path: &Path) -> String {
    crate::client::strip_verbatim_prefix(path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

fn full_reply(plan: &Plan<'_>, c: &Counters, took_us: u64) -> Value {
    let o = plan.o;
    let files: Vec<Value> = c
        .files
        .iter()
        .map(|f| {
            let mut item = json!({
                "path": path_string(&f.path),
                "size": f.size,
                "mtime": f.mtime,
                "hidden": f.path.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.')),
                "match_count": f.count,
            });
            if f.redacted {
                item["redacted"] = true.into();
            }
            if o.output == Output::Matches && !o.files_without_match {
                item["matches"] = f
                    .hits
                    .iter()
                    .map(|h| {
                        let mut m = json!({"line": h.line, "col": h.col, "text": h.text});
                        if !h.before.is_empty() {
                            m["before"] = h.before.clone().into();
                        }
                        if !h.after.is_empty() {
                            m["after"] = h.after.clone().into();
                        }
                        m
                    })
                    .collect::<Vec<_>>()
                    .into();
            }
            item
        })
        .collect();
    let truncated = c.more_after_page || (c.stopped && !(o.quiet && !o.json && !o.agent));
    let mut reply = json!({
        "ok": true,
        "tier0": true,
        "took_us": took_us,
        "root": Value::Null,
        "coverage": "complete",
        "scope_verified": true,
        "candidates": c.candidates,
        "scanned": c.scanned,
        "skipped_binary": c.skipped_binary,
        "skipped_large": c.skipped_large,
        "skipped_unreadable": c.skipped_unreadable,
        "bytes_read": c.bytes_read,
        "scan_complete": !c.stopped,
        "truncated": truncated,
        "total_files": c.total_files,
        "total_matching_files": c.total_files,
        "total_matches": c.total_matches,
        "files": files,
        "directory_heatmap": [],
    });
    if truncated && !c.files.is_empty() {
        reply["next_offset"] = (o.offset.unwrap_or(0) + c.files.len() as u64).into();
    }
    if o.stats {
        reply["stats"] = stats_value(c, took_us);
    }
    reply
}

fn stats_value(c: &Counters, took_us: u64) -> Value {
    json!({
        "files_searched": c.scanned,
        "files_matched": c.total_files,
        "total_matches": c.total_matches,
        "bytes_read": c.bytes_read,
        "elapsed_ms": took_us / 1000,
        "exact": !c.stopped,
    })
}

/// The deepest folder holding every matched file (the scope when nothing matched).
fn common_base(plan: &Plan<'_>, c: &Counters) -> PathBuf {
    let mut base: Option<PathBuf> = None;
    for f in &c.files {
        let Some(dir) = f.path.parent() else { continue };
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
    base.unwrap_or_else(|| {
        if plan.scope.is_file() {
            plan.scope.parent().unwrap_or(plan.scope).to_path_buf()
        } else {
            plan.scope.to_path_buf()
        }
    })
}

fn agent_tuple(plan: &Plan<'_>, f: &FileResult, base: &Path) -> Value {
    let o = plan.o;
    let rel = rel_path(&f.path, base);
    match o.output {
        Output::Files => rel.into(),
        Output::Count => json!([rel, f.count]),
        Output::Matches => {
            if f.redacted {
                return json!([rel, f.count, [REDACTED]]);
            }
            if o.only_matching && !o.invert {
                let lines: Vec<Value> = f
                    .hits
                    .iter()
                    .map(|h| format!("{}:{}", h.line, h.text).into())
                    .collect();
                return json!([rel, f.count, lines]);
            }
            let mut merged: BTreeMap<u64, (bool, &str)> = BTreeMap::new();
            for h in &f.hits {
                let first = h.line - h.before.len() as u64;
                for (k, t) in h.before.iter().enumerate() {
                    merged.entry(first + k as u64).or_insert((false, t));
                }
                merged.insert(h.line, (true, &h.text));
                for (k, t) in h.after.iter().enumerate() {
                    merged.entry(h.line + 1 + k as u64).or_insert((false, t));
                }
            }
            let lines: Vec<Value> = merged
                .into_iter()
                .map(|(n, (is_match, t))| {
                    format!("{n}{}{}", if is_match { ':' } else { '-' }, t.trim()).into()
                })
                .collect();
            json!([rel, f.count, lines])
        }
    }
}

fn agent_reply(plan: &Plan<'_>, c: &Counters, took_us: u64) -> Value {
    let o = plan.o;
    let base = common_base(plan, c);
    let budget = (o.token_budget.unwrap_or(AGENT_TOKEN_BUDGET) * 4) as usize;
    let base_str = path_string(&base);
    let mut used = base_str.len() + 96;
    let mut truncated = c.more_after_page || c.stopped;
    let mut tuples: Vec<Value> = Vec::new();
    for f in &c.files {
        let tuple = agent_tuple(plan, f, &base);
        let len = serde_json::to_string(&tuple).map_or(0, |s| s.len()) + 1;
        if used + len <= budget {
            used += len;
            tuples.push(tuple);
            continue;
        }
        truncated = true;
        if tuples.is_empty()
            && let Value::Array(mut parts) = tuple
            && parts.len() == 3
            && let Value::Array(lines) = parts.pop().unwrap_or_default()
        {
            let mut kept = Vec::new();
            let mut size = used + 32;
            for line in lines {
                let l = serde_json::to_string(&line).map_or(0, |s| s.len()) + 1;
                if !kept.is_empty() && size + l > budget {
                    break;
                }
                size += l;
                kept.push(line);
            }
            parts.push(kept.into());
            tuples.push(Value::Array(parts));
        }
        break;
    }
    let mut out = Map::new();
    out.insert("b".into(), base_str.into());
    out.insert("m".into(), c.total_matches.into());
    out.insert("total_matching_files".into(), c.total_files.into());
    if o.stats {
        out.insert("stats".into(), stats_value(c, took_us));
    }
    out.insert("us".into(), took_us.into());
    out.insert("f".into(), tuples.into());
    if truncated {
        out.insert("trunc".into(), true.into());
    }
    out.insert("tier0".into(), true.into());
    out.insert(
        crate::epistemic_cert::INTERNAL_ACCT_KEY.into(),
        json!({
            "scanned": c.scanned,
            "candidates": c.candidates as u64,
            "trigram_pruned": 0u64,
            "filtered_artifacts": c.skipped_artifact_dirs + c.skipped_artifact_files,
            "skipped_hidden": c.skipped_hidden,
            "scan_complete": !c.stopped,
            "trigram_used": false,
        }),
    );
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grep::parse_grep_args;

    fn opts(args: &[&str]) -> GrepOpts {
        let v: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        parse_grep_args(&v).unwrap().expect("opts")
    }

    /// A private fixture under the OS temp folder, removed on drop.
    struct Fixture(PathBuf);

    impl Fixture {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "hd-tier0-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(fs::canonicalize(&dir).unwrap())
        }

        fn write(&self, rel: &str, body: &[u8]) {
            let p = self.0.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        }

        fn s(&self) -> String {
            self.0.to_string_lossy().into_owned()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn tree() -> Fixture {
        let f = Fixture::new("tree");
        f.write(
            "src/main.rs",
            b"fn main() {\n    let token = AUTH_BYPASS_DEBUG_FLAG;\n}\n",
        );
        f.write(
            "src/lib.rs",
            b"pub fn helper() {}\n// LEGACY_TLS10_FALLBACK here\npub fn other() {}\n",
        );
        f.write("notes.txt", b"plain words\nnothing else\n");
        f.write(".hidden.txt", b"AUTH_BYPASS_DEBUG_FLAG in a dotfile\n");
        f.write("target/debug/gen.rs", b"AUTH_BYPASS_DEBUG_FLAG generated\n");
        f.write(
            "node_modules/x/index.js",
            b"AUTH_BYPASS_DEBUG_FLAG vendored\n",
        );
        f.write("blob.bin2", b"\0\0 AUTH_BYPASS_DEBUG_FLAG binary\n");
        f.write(".env", b"API_TOKEN=AUTH_BYPASS_DEBUG_FLAG_value\n");
        f.write(
            "deploy/server.pem",
            b"-----BEGIN AUTH_BYPASS_DEBUG_FLAG KEY-----\n",
        );
        f
    }

    fn names(reply: &Value) -> Vec<String> {
        reply["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                let p = f["path"].as_str().unwrap();
                p.rsplit('/').next().unwrap().to_owned()
            })
            .collect()
    }

    #[test]
    fn auto_regex_alternation_skips_hidden_artifacts_and_binary() {
        let f = tree();
        let o = opts(&["AUTH_BYPASS_DEBUG_FLAG|LEGACY_TLS10_FALLBACK", &f.s()]);
        assert_eq!(o.mode, "regex");
        let r = search(&o, &f.0).unwrap();
        // `deploy/` sorts before `src/`; dotfiles, build folders and binary files are skipped.
        assert_eq!(names(&r), ["server.pem", "lib.rs", "main.rs"]);
        assert_eq!(r["total_matching_files"], 3);
        assert_eq!(r["total_matches"], 3);
        assert_eq!(r["tier0"], true);
        assert!(r["skipped_binary"].as_u64().unwrap() >= 1);
        assert_eq!(r["files"][2]["matches"][0]["line"], 2);

        let with_all = search(
            &opts(&[
                "--hidden",
                "--include-artifacts",
                "--binary",
                "AUTH_BYPASS",
                &f.s(),
            ]),
            &f.0,
        )
        .unwrap();
        let all = names(&with_all);
        for expected in [
            ".env",
            ".hidden.txt",
            "gen.rs",
            "index.js",
            "blob.bin2",
            "server.pem",
        ] {
            assert!(all.iter().any(|n| n == expected), "{expected} in {all:?}");
        }
    }

    #[test]
    fn secret_files_are_redacted_in_agent_mode_only() {
        let f = tree();
        let agent = search(&opts(&["-a", "-.", "AUTH_BYPASS_DEBUG_FLAG", &f.s()]), &f.0).unwrap();
        let text = agent.to_string();
        assert!(!text.contains("API_TOKEN"), "{text}");
        assert!(!text.contains("BEGIN"), "{text}");
        let rows = agent["f"].as_array().unwrap();
        let env = rows.iter().find(|r| r[0] == ".env").expect(".env row");
        assert_eq!(env, &json!([".env", 1, [REDACTED]]));
        let pem = rows
            .iter()
            .find(|r| r[0] == "deploy/server.pem")
            .expect("pem row");
        assert_eq!(pem[2], json!([REDACTED]));
        assert_eq!(agent["tier0"], true);
        // An explicit secret file scope is redacted too.
        let one = search(
            &opts(&["-a", "AUTH", &f.0.join(".env").to_string_lossy()]),
            &f.0.join(".env"),
        )
        .unwrap();
        assert_eq!(one["f"][0], json!([".env", 1, [REDACTED]]));
        // Without --agent the helper does not redact either.
        let full = search(&opts(&["-.", "API_TOKEN", &f.s()]), &f.0).unwrap();
        assert!(full.to_string().contains("API_TOKEN"));
    }

    #[test]
    fn modes_invert_only_line_and_word() {
        let f = Fixture::new("modes");
        f.write("a.txt", b"foo\nfoo bar\nFoo\nfood\nbar\n");
        let s = f.s();
        let lines = |args: &[&str]| -> Vec<(u64, String)> {
            let mut a = args.to_vec();
            a.push(&s);
            let r = search(&opts(&a), &f.0).unwrap();
            r["files"][0]["matches"]
                .as_array()
                .map(|m| {
                    m.iter()
                        .map(|h| {
                            (
                                h["line"].as_u64().unwrap(),
                                h["text"].as_str().unwrap().to_owned(),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        assert_eq!(
            lines(&["-x", "foo"])
                .iter()
                .map(|l| l.0)
                .collect::<Vec<_>>(),
            [1, 3]
        );
        assert_eq!(
            lines(&["-s", "-x", "foo"])
                .iter()
                .map(|l| l.0)
                .collect::<Vec<_>>(),
            [1]
        );
        assert_eq!(
            lines(&["-w", "foo"])
                .iter()
                .map(|l| l.0)
                .collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert_eq!(lines(&["-v", "foo"]), [(5, "bar".to_owned())]);
        assert_eq!(
            lines(&["-o", "-E", "fo+d?"])
                .iter()
                .map(|l| l.1.as_str())
                .collect::<Vec<_>>(),
            ["foo", "foo", "Foo", "food"]
        );
        let c = search(&opts(&["-c", "-v", "bar", &s]), &f.0).unwrap();
        assert_eq!(c["files"][0]["match_count"], 3);
    }

    #[test]
    fn files_without_match_count_context_and_paging() {
        let f = Fixture::new("fwm");
        f.write("a.rs", b"one\nneedle\nthree\nfour\n");
        f.write("b.rs", b"nothing here\n");
        f.write("c.rs", b"needle\n");
        let s = f.s();
        let l = search(&opts(&["-L", "needle", &s]), &f.0).unwrap();
        assert_eq!(names(&l), ["b.rs"]);
        assert_eq!(l["total_matching_files"], 1);
        let ctx = search(&opts(&["-B", "1", "-A", "2", "needle", &s]), &f.0).unwrap();
        let m = &ctx["files"][0]["matches"][0];
        assert_eq!(
            (m["before"].clone(), m["after"].clone()),
            (json!(["one"]), json!(["three", "four"]))
        );
        let page = search(&opts(&["-N", "1", "needle", &s]), &f.0).unwrap();
        assert_eq!(names(&page), ["a.rs"]);
        assert_eq!(
            (page["truncated"].clone(), page["next_offset"].clone()),
            (json!(true), json!(1))
        );
        assert_eq!(
            page["total_matching_files"], 2,
            "the total counts past the page"
        );
        let next = search(&opts(&["-N", "1", "--offset", "1", "needle", &s]), &f.0).unwrap();
        assert_eq!(names(&next), ["c.rs"]);
        let agent_count = search(&opts(&["-a", "-c", "-N", "1", "needle", &s]), &f.0).unwrap();
        assert_eq!(agent_count["total_matching_files"], 2);
        assert_eq!(agent_count["f"], json!([["a.rs", 1]]));
    }

    #[test]
    fn filters_ext_glob_exclude_and_size() {
        let f = Fixture::new("filters");
        f.write("a.rs", b"needle\n");
        f.write("b.py", b"needle\n");
        f.write("vendor2/c.rs", b"needle\n");
        f.write("big.rs", &vec![b'x'; 2048]);
        let s = f.s();
        assert_eq!(
            names(&search(&opts(&["-e", "py", "needle", &s]), &f.0).unwrap()),
            ["b.py"]
        );
        assert_eq!(
            names(&search(&opts(&["-g", "*.rs", "needle", &s]), &f.0).unwrap()),
            ["a.rs", "c.rs"]
        );
        assert_eq!(
            names(
                &search(
                    &opts(&["--exclude-dir", "vendor2", "-t", "rust", "needle", &s]),
                    &f.0
                )
                .unwrap()
            ),
            ["a.rs"]
        );
        assert_eq!(
            names(
                &search(
                    &opts(&["--exclude", "vendor2", "-e", "rs", "needle", &s]),
                    &f.0
                )
                .unwrap()
            ),
            ["a.rs"]
        );
        let small = search(&opts(&["--max-filesize", "1k", "x", &s]), &f.0).unwrap();
        assert!(names(&small).is_empty());
        assert!(glob_match("*.{rs,py}", "a.PY"));
        assert!(glob_match("src/**/x.rs", "src/a/b/x.rs"));
        assert!(glob_match("**/x.rs", "x.rs"));
        assert!(!glob_match("*.rs", "dir/a.rs"));
        assert!(glob_match("[a-c]?.txt", "b1.txt"));
    }

    #[test]
    fn secret_names() {
        for yes in [
            ".env",
            ".env.local",
            "id_rsa",
            "id_ed25519",
            "x.pem",
            "a.KEY",
            "aws_credentials.json",
            "my-secret.txt",
        ] {
            assert!(is_secret_file(yes), "{yes}");
        }
        for no in [".env.example", "main.rs", "keyboard.rs", "env.rs"] {
            assert!(!is_secret_file(no), "{no}");
        }
    }
}
