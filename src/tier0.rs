//! Tier 0: direct, in-process walk and SIMD parallel scan for `hyp grep` when the helper cannot
//! answer (a scope outside every indexed root, an excluded or unindexed folder, `--no-daemon`,
//! `HYPERDRIVE_TIER0=1`, no daemon at all, or a helper that predates grep v2 options).
//!
//! Mirrors the helper's rules plus `git`/`ripgrep` `.gitignore` / `.ignore` / `.git/info/exclude`
//! parity: dot names, build folders, and gitignored paths are skipped unless asked for (or named
//! in the scope), binary files (a NUL in the first 8 KiB, or a binary extension) are skipped
//! unless `--binary`, files over 64 MiB are skipped (`--max-filesize`, at most 64 MiB), and in
//! `--agent` mode the lines of credential files are never printed unless `--include-secrets`.
//! Symlinks are never followed. The reply is a helper-shaped JSON value (full or agent), so every
//! output format works unchanged.

use crate::format;
use crate::gitignore::IgnoreStack;
use crate::grep::{GrepOpts, Output, context_pair};
use memchr::{memchr, memchr_iter, memchr2, memmem, memrchr};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

const DEFAULT_MAX_FILESIZE: u64 = 64 * 1024 * 1024;
const MAX_FILESIZE: u64 = 64 * 1024 * 1024;
const MAX_LONG_LINE_WINDOWS: u64 = 16;
const LONG_LINE_MULTI_WINDOW_MIN_BYTES: usize = 512;
const MAX_CANDIDATES: usize = 250_000;
const TIME_BUDGET: Duration = Duration::from_secs(10);
const MAX_DEPTH: usize = 256;
const PROBE: usize = 8_192;
const INITIAL_READ_BUF: usize = 64 * 1024;
const KEEP_BUF_CAP: usize = 128 * 1024;
/// Stay single-threaded up to this many candidates so tiny folders pay 0 thread-spawn overhead.
const PARALLEL_MIN_FILES: usize = 80;
/// Contiguous candidates pulled per worker batch (preserves directory-fd sibling locality).
const WORK_BLOCK: usize = 32;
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

fn is_secret_file_lower(lower: &str) -> bool {
    if lower == ".env"
        || (lower.starts_with(".env.")
            && !matches!(lower, ".env.example" | ".env.sample" | ".env.template"))
    {
        return true;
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
    EXACT.contains(&lower)
        || EXTS
            .iter()
            .any(|ext| lower.len() > ext.len() && lower.ends_with(ext))
        || lower.contains("credential")
        || lower.contains("secret")
}

/// Credential file names whose lines are redacted in agent mode (matches `hyperdrive-grep`).
pub fn is_secret_file(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_ascii() && bytes.len() <= 256 {
        let mut buf = [0u8; 256];
        for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
            *dst = src.to_ascii_lowercase();
        }
        if let Ok(lower) = std::str::from_utf8(&buf[..bytes.len()]) {
            return is_secret_file_lower(lower);
        }
    }
    let lower = name.to_ascii_lowercase();
    is_secret_file_lower(&lower)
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

#[inline]
fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

/// Approximate byte rarity ranking for ASCII code/text (lower = rarer byte -> faster `memchr2`
/// anchor for case-insensitive literal scanning).
#[inline]
fn ascii_rarity(b: u8) -> u8 {
    match b.to_ascii_lowercase() {
        b' ' | b'\t' | b'\n' | b'\r' => 255,
        b'e' | b't' | b'a' | b'o' | b'i' | b'n' | b's' | b'r' => 200,
        b'l' | b'c' | b'd' | b'u' | b'm' | b'p' | b'f' | b'h' => 150,
        b'_' | b'.' | b'(' | b')' | b':' | b';' | b',' | b'/' | b'-' => 140,
        b'g' | b'y' | b'b' | b'v' | b'k' | b'w' | b'0'..=b'9' => 90,
        b'x' | b'q' | b'j' | b'z' => 20,
        _ => 40,
    }
}

struct ExactNeedle {
    finder: memmem::Finder<'static>,
    len: usize,
}

struct FoldNeedle {
    lower: Vec<u8>,
    rare_off: usize,
    rare_lo: u8,
    rare_hi: u8,
}

impl FoldNeedle {
    fn new(lower: Vec<u8>) -> Self {
        let mut best_off = 0usize;
        let mut best_score = u8::MAX;
        for (idx, &b) in lower.iter().enumerate() {
            let score = ascii_rarity(b);
            if score < best_score {
                best_score = score;
                best_off = idx;
            }
        }
        let rare_lo = lower[best_off];
        let rare_hi = rare_lo.to_ascii_uppercase();
        Self {
            lower,
            rare_off: best_off,
            rare_lo,
            rare_hi,
        }
    }

    #[inline]
    fn find_in(&self, hay: &[u8]) -> Option<usize> {
        let n = self.lower.len();
        if n == 0 || hay.len() < n {
            return None;
        }
        let tail_rem = n - 1 - self.rare_off;
        let mut pos = self.rare_off;
        let search_end = hay.len() - tail_rem;
        while pos < search_end {
            let rel = if self.rare_lo == self.rare_hi {
                memchr(self.rare_lo, &hay[pos..search_end])?
            } else {
                memchr2(self.rare_lo, self.rare_hi, &hay[pos..search_end])?
            };
            let hit = pos + rel;
            let start = hit - self.rare_off;
            if hay[start..start + n].eq_ignore_ascii_case(&self.lower) {
                return Some(start);
            }
            pos = hit + 1;
        }
        None
    }
}

enum Kind {
    /// SIMD case-sensitive literals (`memchr::memmem::Finder`).
    ExactLiterals(Vec<ExactNeedle>),
    /// SIMD ASCII case-folded literals (`memchr2` rare-byte anchor).
    FoldLiterals(Vec<FoldNeedle>),
    /// `-x` literal: the line equals a needle.
    WholeLine {
        needles: Vec<Vec<u8>>,
        fold: bool,
    },
    Regex(regex_lite::Regex),
}

/// Checks whether a regex pattern is a pure alternation of literal strings (`A|B|C` or
/// `(?:A)|(?:B)` produced by `grep.rs` for multiple `-e` flags), returning the literal branches
/// so Tier 0 can scan them with SIMD `memmem`/`memchr2` instead of NFA line-by-line matching.
fn split_literal_alternation(pattern: &str) -> Option<Vec<&str>> {
    if pattern.is_empty() {
        return None;
    }
    let mut branches = Vec::new();
    for raw in pattern.split('|') {
        let mut part = raw;
        if let Some(inner) = part.strip_prefix("(?:").and_then(|s| s.strip_suffix(')')) {
            part = inner;
        }
        if part.is_empty() {
            return None;
        }
        if part.bytes().any(|b| {
            matches!(
                b,
                b'\\'
                    | b'.'
                    | b'*'
                    | b'+'
                    | b'?'
                    | b'('
                    | b')'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b'^'
                    | b'$'
                    | b'|'
            )
        }) {
            return None;
        }
        branches.push(part);
    }
    (!branches.is_empty()).then_some(branches)
}

/// The Tier 0 matcher: SIMD literal & alternation search plus linear-time regex fallback.
pub struct Matcher {
    kind: Kind,
    symbol: bool,
    /// True when whole-buffer `&[u8]` scanning is safe (no needle contains `\n` or `\r`).
    whole_buf_safe: bool,
    /// True when whole-buffer `!re.is_match(text)` negative pre-check is sound (`#156`, `G1-156B`).
    regex_precheck_safe: bool,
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

        // Promote pure literal alternations (`A|B|C`) in regex mode directly to SIMD literal scan.
        if regex
            && !o.line_regexp
            && let Some(branches) = split_literal_alternation(patterns[0])
            && (!insensitive || branches.iter().all(|b| b.is_ascii()))
        {
            let whole_buf_safe = branches
                .iter()
                .all(|b| !b.as_bytes().contains(&b'\n') && !b.as_bytes().contains(&b'\r'));
            let kind = if insensitive {
                Kind::FoldLiterals(
                    branches
                        .into_iter()
                        .map(|p| FoldNeedle::new(p.as_bytes().to_ascii_lowercase()))
                        .collect(),
                )
            } else {
                Kind::ExactLiterals(
                    branches
                        .into_iter()
                        .map(|p| ExactNeedle {
                            finder: memmem::Finder::new(p.as_bytes()).into_owned(),
                            len: p.len(),
                        })
                        .collect(),
                )
            };
            return Ok(Self {
                kind,
                symbol,
                whole_buf_safe,
                regex_precheck_safe: false,
            });
        }

        let ascii = patterns.iter().all(|p| p.is_ascii());
        let build = |body: String| -> Result<Kind, String> {
            let anchored = if o.line_regexp {
                format!("^(?:{body})$")
            } else {
                body
            };
            regex_lite::RegexBuilder::new(&anchored)
                .case_insensitive(insensitive)
                .multi_line(true)
                .crlf(true)
                .dot_matches_new_line(false)
                .size_limit(2 << 20)
                .build()
                .map(Kind::Regex)
                .map_err(|e| format!("invalid regex: {}", first_line(&e.to_string())))
        };
        let (kind, whole_buf_safe, regex_precheck_safe) = if regex {
            let precheck_safe = !patterns[0].contains("(?-");
            (build(patterns[0].to_owned())?, false, precheck_safe)
        } else if insensitive && !ascii {
            (
                build(
                    patterns
                        .iter()
                        .map(|p| regex_lite::escape(p))
                        .collect::<Vec<_>>()
                        .join("|"),
                )?,
                false,
                true,
            )
        } else if o.line_regexp {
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
            (
                Kind::WholeLine {
                    needles,
                    fold: insensitive,
                },
                false,
                false,
            )
        } else {
            let safe = patterns
                .iter()
                .all(|p| !p.as_bytes().contains(&b'\n') && !p.as_bytes().contains(&b'\r'));
            let k = if insensitive {
                Kind::FoldLiterals(
                    patterns
                        .iter()
                        .map(|p| FoldNeedle::new(p.as_bytes().to_ascii_lowercase()))
                        .collect(),
                )
            } else {
                Kind::ExactLiterals(
                    patterns
                        .iter()
                        .map(|p| ExactNeedle {
                            finder: memmem::Finder::new(p.as_bytes()).into_owned(),
                            len: p.len(),
                        })
                        .collect(),
                )
            };
            (k, safe, false)
        };
        Ok(Self {
            kind,
            symbol,
            whole_buf_safe,
            regex_precheck_safe,
        })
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

    #[inline]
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
            Kind::ExactLiterals(_) | Kind::FoldLiterals(_) => self.find_literal_raw(hay, from),
        }
    }

    #[inline]
    fn find_literal_raw(&self, hay: &[u8], from: usize) -> Option<(usize, usize)> {
        if from >= hay.len() {
            return None;
        }
        let slice = &hay[from..];
        match &self.kind {
            Kind::ExactLiterals(needles) => {
                if needles.len() == 1 {
                    let n = &needles[0];
                    return n.finder.find(slice).map(|s| (from + s, from + s + n.len));
                }
                let mut best: Option<(usize, usize)> = None;
                for n in needles {
                    // Bound scan to the earliest hit already found by an earlier branch.
                    let limit = match best {
                        Some((bs, _)) => (bs - from).saturating_add(n.len).min(slice.len()),
                        None => slice.len(),
                    };
                    if let Some(s) = n.finder.find(&slice[..limit]) {
                        let cand = (from + s, from + s + n.len);
                        if best.is_none_or(|(bs, be)| cand.0 < bs || (cand.0 == bs && cand.1 > be))
                        {
                            best = Some(cand);
                        }
                    }
                }
                best
            }
            Kind::FoldLiterals(needles) => {
                if needles.len() == 1 {
                    let n = &needles[0];
                    return n
                        .find_in(slice)
                        .map(|s| (from + s, from + s + n.lower.len()));
                }
                let mut best: Option<(usize, usize)> = None;
                for n in needles {
                    let limit = match best {
                        Some((bs, _)) => (bs - from).saturating_add(n.lower.len()).min(slice.len()),
                        None => slice.len(),
                    };
                    if let Some(s) = n.find_in(&slice[..limit]) {
                        let cand = (from + s, from + s + n.lower.len());
                        if best.is_none_or(|(bs, be)| cand.0 < bs || (cand.0 == bs && cand.1 > be))
                        {
                            best = Some(cand);
                        }
                    }
                }
                best
            }
            _ => None,
        }
    }

    /// Finds the earliest valid literal match in raw bytes `hay[from..]`, enforcing word boundaries
    /// when `self.symbol` is set. Used by the zero-allocation whole-buffer fast path.
    #[inline]
    fn find_valid_literal_bytes(&self, hay: &[u8], from: usize) -> Option<(usize, usize)> {
        let mut at = from;
        loop {
            let (s, e) = self.find_literal_raw(hay, at)?;
            if !self.symbol
                || ((s == 0 || !is_ident_byte(hay[s - 1]))
                    && (e >= hay.len() || !is_ident_byte(hay[e])))
            {
                return Some((s, e));
            }
            at = s + 1;
            if at >= hay.len() {
                return None;
            }
        }
    }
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
    use_gitignore: bool,
    has_file_filters: bool,
    needs_file_meta: bool,
    max_size: u64,
    max_files: u64,
    per_file: u64,
    max_chars: usize,
    before: u64,
    after: u64,
    redact: bool,
    per_file_auto: bool,
    names_named: bool,
    lower_exts: Vec<String>,
    lower_excludes: Vec<String>,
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

impl Counters {
    fn merge_worker(&mut self, other: &WorkerStats) {
        self.candidates += other.candidates;
        self.scanned += other.scanned;
        self.skipped_binary += other.skipped_binary;
        self.skipped_large += other.skipped_large;
        self.skipped_unreadable += other.skipped_unreadable;
        self.bytes_read += other.bytes_read;
        self.stopped |= other.stopped;
    }
}

#[derive(Default)]
struct WorkerStats {
    candidates: usize,
    scanned: u64,
    skipped_binary: u64,
    skipped_large: u64,
    skipped_unreadable: u64,
    bytes_read: u64,
    stopped: bool,
}

struct CandidateEntry {
    dir_idx: u32,
    name: OsString,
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
    let include_artifacts = o.include_artifacts || scope_is_inside_artifact_dir(scope);
    let plan = Plan {
        o,
        matcher,
        scope,
        show_hidden: hidden_only || o.hidden || crate::path_contains_dot_component(scope),
        hidden_only,
        include_artifacts,
        use_gitignore: !hidden_only && !include_artifacts && !o.no_ignore,
        has_file_filters: !o.name_is.is_empty()
            || !o.globs.is_empty()
            || !o.not_globs.is_empty()
            || !o.exclude.is_empty(),
        needs_file_meta: o.json,
        max_size: o
            .size_max
            .unwrap_or(DEFAULT_MAX_FILESIZE)
            .clamp(1, MAX_FILESIZE),
        max_files: if o.quiet && !o.json && !o.agent {
            1
        } else if o.output == Output::Files && !o.agent {
            o.raw_limit().or(o.limit).unwrap_or(DEFAULT_MAX_FILES)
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
        redact: o.agent && !o.include_secrets(),
        per_file_auto: o.per_file.is_none()
            && !o.quiet
            && (o.explicit_agent || o.auto_agent || o.toon),
        names_named: !o.globs.is_empty() || !o.name_is.is_empty(),
        lower_exts: o.exts.iter().map(|e| e.to_ascii_lowercase()).collect(),
        lower_excludes: o.exclude.iter().map(|w| w.to_ascii_lowercase()).collect(),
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
            let mut ws = WorkerStats::default();
            let mut buf = Vec::with_capacity(INITIAL_READ_BUF);
            if let Some(hit) = scan_explicit_file(&plan, scope, &meta, &mut buf, &mut ws) {
                c.merge_worker(&ws);
                push_matched_file(&plan, &mut c, hit);
            } else {
                c.merge_worker(&ws);
            }
        }
    } else if meta.is_dir() {
        let mut dirs: Vec<PathBuf> = Vec::with_capacity(32);
        let mut candidates: Vec<CandidateEntry> = Vec::with_capacity(128);
        let mut ignore = plan.use_gitignore.then(|| IgnoreStack::for_scope(scope));
        collect_candidates(
            &plan,
            &mut c,
            &mut ignore,
            scope,
            0,
            false,
            deadline,
            &mut dirs,
            &mut candidates,
        );
        scan_collected(&plan, &mut c, &dirs, &candidates, deadline);
    }
    let took_us = started.elapsed().as_micros() as u64;
    Ok(if o.agent {
        agent_reply(&plan, &c, took_us)
    } else {
        full_reply(&plan, &c, took_us)
    })
}

fn is_non_artifact_source_target_dir(path: &Path) -> bool {
    !path.join("CACHEDIR.TAG").is_file()
        && !path.join(".rustc_info.json").is_file()
        && !path.join("debug").is_dir()
        && !path.join("release").is_dir()
        && (path.join("Makefile").is_file()
            || path.join("Kbuild").is_file()
            || path.join("Kconfig").is_file()
            || path.join("CMakeLists.txt").is_file()
            || path.join("meson.build").is_file()
            || path
                .parent()
                .and_then(|p| p.file_name())
                .is_some_and(|p| p.eq_ignore_ascii_case("include")))
}

fn push_matched_file(plan: &Plan<'_>, c: &mut Counters, hit: FileResult) {
    let o = plan.o;
    c.total_files += 1;
    c.total_matches += hit.count;
    c.matched_seen += 1;
    if c.matched_seen <= o.offset.unwrap_or(0) {
        return;
    }
    if (c.files.len() as u64) < plan.max_files {
        c.files.push(hit);
        if o.quiet && !o.json && !o.agent {
            c.stopped = true;
        }
    } else {
        c.more_after_page = true;
    }
}

/// Checks ASCII file extension against `BINARY_EXTENSIONS` without heap allocation.
#[inline]
fn extract_ext_lower<'a>(name_bytes: &[u8], scratch: &'a mut [u8; 32]) -> Option<&'a str> {
    let dot = memrchr(b'.', name_bytes)?;
    let ext = &name_bytes[dot + 1..];
    if ext.is_empty() || ext.len() > scratch.len() || !ext.is_ascii() {
        return None;
    }
    for (dst, &src) in scratch[..ext.len()].iter_mut().zip(ext) {
        *dst = src.to_ascii_lowercase();
    }
    std::str::from_utf8(&scratch[..ext.len()]).ok()
}

#[inline]
fn ends_with_ignore_ascii_case(hay: &[u8], suf: &[u8]) -> bool {
    hay.len() >= suf.len() && hay[hay.len() - suf.len()..].eq_ignore_ascii_case(suf)
}

#[allow(clippy::too_many_arguments)]
fn collect_candidates(
    plan: &Plan<'_>,
    c: &mut Counters,
    ignore: &mut Option<IgnoreStack>,
    dir: &Path,
    depth: usize,
    in_hidden_dir: bool,
    deadline: Instant,
    dirs: &mut Vec<PathBuf>,
    candidates: &mut Vec<CandidateEntry>,
) {
    if c.stopped || depth > MAX_DEPTH {
        return;
    }
    if (dirs.len() & 15) == 0 && Instant::now() >= deadline {
        c.stopped = true;
        return;
    }
    let Ok(read) = fs::read_dir(dir) else {
        return;
    };
    let mut raw_entries: Vec<(OsString, fs::FileType)> = Vec::new();
    let mut has_cachedir_tag = false;
    let mut has_git = false;
    let mut has_gitignore = false;
    let mut has_ignore = false;

    for entry in read.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let fname = entry.file_name();
        if !plan.include_artifacts
            && depth > 0
            && ft.is_file()
            && (fname.eq_ignore_ascii_case("CACHEDIR.TAG")
                || fname.eq_ignore_ascii_case(".rustc_info.json"))
        {
            has_cachedir_tag = true;
            break;
        }
        if ignore.is_some() {
            if fname == ".git" {
                has_git = true;
            } else if ft.is_file() && fname == ".gitignore" {
                has_gitignore = true;
            } else if ft.is_file() && fname == ".ignore" {
                has_ignore = true;
            }
        }
        raw_entries.push((fname, ft));
    }

    if has_cachedir_tag {
        c.skipped_artifact_dirs += 1;
        return;
    }

    let frame = ignore
        .as_mut()
        .map(|ig| ig.enter_dir(dir, has_git, has_gitignore, has_ignore));

    let dir_idx = dirs.len() as u32;
    dirs.push(dir.to_path_buf());

    let mut subdirs: Vec<(PathBuf, bool)> = Vec::new();
    let mut ext_buf = [0u8; 32];
    let mut scratch_path = dir.to_path_buf();
    let o = plan.o;

    for (fname, ft) in raw_entries {
        if c.stopped {
            break;
        }
        #[cfg(unix)]
        let name_bytes: &[u8] = {
            use std::os::unix::ffi::OsStrExt;
            fname.as_bytes()
        };
        #[cfg(not(unix))]
        let name_bytes_cow = fname.to_string_lossy();
        #[cfg(not(unix))]
        let name_bytes: &[u8] = name_bytes_cow.as_bytes();
        let is_dot = name_bytes.first() == Some(&b'.');

        if ft.is_dir() {
            let name_str = fname.to_string_lossy();
            if !plan.include_artifacts && ARTIFACT_FOLDERS.contains(&name_str.as_ref()) {
                let keep_source_target = if name_str.eq_ignore_ascii_case("target") {
                    scratch_path.push(&fname);
                    let keep = is_non_artifact_source_target_dir(&scratch_path);
                    scratch_path.pop();
                    keep
                } else {
                    false
                };
                if !keep_source_target {
                    c.skipped_artifact_dirs += 1;
                    continue;
                }
            }
            if is_dot && !plan.show_hidden {
                c.skipped_hidden += 1;
                continue;
            }
            if !plan.lower_excludes.is_empty()
                && o.exclude.iter().any(|w| name_str.eq_ignore_ascii_case(w))
            {
                continue;
            }
            scratch_path.push(&fname);
            let dir_ignored = ignore
                .as_ref()
                .is_some_and(|ig| !ig.is_empty() && ig.is_ignored(&scratch_path, name_bytes, true));
            let glob_excluded = !dir_ignored
                && !o.not_globs.is_empty()
                && dir_excluded_by_not_globs(plan, &name_str, &scratch_path);
            if !dir_ignored && !glob_excluded {
                subdirs.push((scratch_path.clone(), in_hidden_dir || is_dot));
            }
            scratch_path.pop();
        } else if ft.is_file() {
            let is_hidden = in_hidden_dir || is_dot;
            if is_hidden && !plan.show_hidden {
                c.skipped_hidden += 1;
                continue;
            }
            if plan.hidden_only && !is_hidden {
                continue;
            }
            // Fast stack-only extension filter (zero allocation).
            let ext = extract_ext_lower(name_bytes, &mut ext_buf);
            if !plan.lower_exts.is_empty()
                && !ext.is_some_and(|e| plan.lower_exts.iter().any(|x| x == e))
            {
                continue;
            }
            if !o.binary
                && let Some(e) = ext
                && BINARY_EXTENSIONS.contains(&e)
                && !plan.lower_exts.iter().any(|x| x == e)
            {
                continue;
            }
            if o.agent
                && !o.include_artifacts
                && !plan.names_named
                && (LOCKFILES
                    .iter()
                    .any(|l| name_bytes.eq_ignore_ascii_case(l.as_bytes()))
                    || MINIFIED_SUFFIXES
                        .iter()
                        .any(|s| ends_with_ignore_ascii_case(name_bytes, s.as_bytes())))
            {
                c.skipped_artifact_files += 1;
                continue;
            }
            if let Some(ig) = ignore.as_ref()
                && !ig.is_empty()
            {
                scratch_path.push(&fname);
                let ignored = ig.is_ignored(&scratch_path, name_bytes, false);
                scratch_path.pop();
                if ignored {
                    continue;
                }
            }
            if plan.has_file_filters && !matches_file_filters(plan, dir, &fname) {
                continue;
            }
            if candidates.len() >= MAX_CANDIDATES {
                c.stopped = true;
                break;
            }
            candidates.push(CandidateEntry {
                dir_idx,
                name: fname,
            });
        }
    }

    for (child_path, child_hidden) in subdirs {
        if c.stopped {
            break;
        }
        collect_candidates(
            plan,
            c,
            ignore,
            &child_path,
            depth + 1,
            child_hidden,
            deadline,
            dirs,
            candidates,
        );
    }

    if let (Some(ig), Some(f)) = (ignore.as_mut(), frame) {
        ig.leave_dir(f);
    }
}

fn dir_excluded_by_not_globs(plan: &Plan<'_>, name: &str, path: &Path) -> bool {
    let mut rel_cache: Option<String> = None;
    for g in &plan.o.not_globs {
        if let Some(dir_glob) = g.strip_suffix('/') {
            let dir_glob = dir_glob.strip_prefix("**/").unwrap_or(dir_glob);
            if dir_glob.contains('/') {
                let rel = rel_cache.get_or_insert_with(|| rel_path(path, plan.scope));
                if glob_match(dir_glob, rel) {
                    return true;
                }
            } else if glob_match(dir_glob, name) {
                return true;
            }
        }
    }
    false
}

fn single_glob_hit(g: &str, name: &str, rel: &str) -> bool {
    if let Some(open) = g.find('{')
        && let Some(close_rel) = g[open..].find('}')
    {
        let close = open + close_rel;
        let (head, tail) = (&g[..open], &g[close + 1..]);
        return g[open + 1..close]
            .split(',')
            .any(|alt| single_glob_hit(&format!("{head}{alt}{tail}"), name, rel));
    }
    if g.contains('/') {
        let g_clean = g.strip_prefix("./").unwrap_or(g);
        if let Some(dir_glob) = g_clean.strip_suffix('/') {
            let dir_glob = dir_glob.strip_prefix("**/").unwrap_or(dir_glob);
            return rel
                .rsplit_once('/')
                .map(|(parent, _)| parent)
                .is_some_and(|parent| {
                    if dir_glob.contains('/') {
                        glob_match(dir_glob, parent)
                    } else {
                        parent.split('/').any(|seg| glob_match(dir_glob, seg))
                    }
                });
        }
        glob_match(g_clean.trim_start_matches("**/"), rel) || glob_match(g_clean, rel)
    } else {
        glob_match(g, name)
    }
}

fn matches_file_filters(plan: &Plan<'_>, dir: &Path, fname: &std::ffi::OsStr) -> bool {
    let o = plan.o;
    let name = fname.to_string_lossy();
    if !o.name_is.is_empty() && !o.name_is.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
        return false;
    }
    if o.globs.is_empty() && o.not_globs.is_empty() && plan.lower_excludes.is_empty() {
        return true;
    }
    let path = dir.join(fname);
    let rel = rel_path(&path, plan.scope);
    if !o.globs.is_empty() && !o.globs.iter().any(|g| single_glob_hit(g, &name, &rel)) {
        return false;
    }
    if o.not_globs
        .iter()
        .any(|g| !g.ends_with('/') && single_glob_hit(g, &name, &rel))
    {
        return false;
    }
    if !plan.lower_excludes.is_empty() {
        let lower = name.to_ascii_lowercase();
        let lower_rel = rel.to_ascii_lowercase();
        if plan
            .lower_excludes
            .iter()
            .any(|w| lower.contains(w) || lower_rel.split('/').any(|part| part == w))
        {
            return false;
        }
    }
    true
}

/// Per-worker directory-fd cache for single-component `openat(dir_fd, leaf, ...)` on Unix.
#[cfg(unix)]
struct DirOpener {
    dir_idx: u32,
    fd: Option<std::os::fd::OwnedFd>,
}

#[cfg(unix)]
impl DirOpener {
    fn new() -> Self {
        Self {
            dir_idx: u32::MAX,
            fd: None,
        }
    }

    fn open_candidate(
        &mut self,
        dirs: &[PathBuf],
        dir_idx: u32,
        name: &std::ffi::OsStr,
    ) -> io::Result<File> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;
        let leaf = name.as_bytes();
        if leaf.is_empty() || leaf.len() >= 255 || leaf.contains(&0) {
            return open_no_follow(&dirs[dir_idx as usize].join(name));
        }
        if self.dir_idx != dir_idx || self.fd.is_none() {
            self.fd = None;
            self.dir_idx = u32::MAX;
            let p_bytes = dirs[dir_idx as usize].as_os_str().as_bytes();
            if p_bytes.is_empty() || p_bytes.len() >= 4095 || p_bytes.contains(&0) {
                return open_no_follow(&dirs[dir_idx as usize].join(name));
            }
            let mut dir_buf = [0u8; 4096];
            dir_buf[..p_bytes.len()].copy_from_slice(p_bytes);
            let raw = unsafe {
                libc::open(
                    dir_buf.as_ptr().cast::<libc::c_char>(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if raw < 0 {
                return open_no_follow(&dirs[dir_idx as usize].join(name));
            }
            self.fd = Some(unsafe { OwnedFd::from_raw_fd(raw) });
            self.dir_idx = dir_idx;
        }
        let dir_fd = self.fd.as_ref().unwrap().as_raw_fd();
        let mut leaf_buf = [0u8; 256];
        leaf_buf[..leaf.len()].copy_from_slice(leaf);
        let raw_file = unsafe {
            libc::openat(
                dir_fd,
                leaf_buf.as_ptr().cast::<libc::c_char>(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw_file < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(raw_file) })
    }
}

#[cfg(unix)]
fn open_no_follow(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

#[cfg(not(unix))]
struct DirOpener;

#[cfg(not(unix))]
impl DirOpener {
    fn new() -> Self {
        Self
    }

    fn open_candidate(
        &mut self,
        dirs: &[PathBuf],
        dir_idx: u32,
        name: &std::ffi::OsStr,
    ) -> io::Result<File> {
        File::open(dirs[dir_idx as usize].join(name))
    }
}

#[cfg(not(unix))]
fn open_no_follow(path: &Path) -> io::Result<File> {
    File::open(path)
}

fn scan_collected(
    plan: &Plan<'_>,
    c: &mut Counters,
    dirs: &[PathBuf],
    candidates: &[CandidateEntry],
    deadline: Instant,
) {
    if candidates.is_empty() {
        return;
    }
    let avail = std::thread::available_parallelism().map_or(1, |n| n.get());
    let explicit_threads = plan.o.threads();
    let stop_quiet = plan.o.quiet && !plan.o.json && !plan.o.agent;
    let found_quiet = AtomicBool::new(false);

    let force_serial = explicit_threads == Some(1);
    let mut matched: Vec<FileResult> = if force_serial
        || (explicit_threads.is_none() && (candidates.len() < PARALLEL_MIN_FILES || avail <= 1))
        || candidates.len() <= 1
    {
        let mut opener = DirOpener::new();
        let mut buf = Vec::with_capacity(INITIAL_READ_BUF);
        let mut ws = WorkerStats::default();
        let mut out = Vec::new();
        for (idx, entry) in candidates.iter().enumerate() {
            if (idx & 63) == 0 && Instant::now() >= deadline {
                ws.stopped = true;
                break;
            }
            if let Some(hit) =
                scan_candidate_entry(plan, dirs, entry, &mut opener, &mut buf, &mut ws)
            {
                out.push(hit);
                if stop_quiet {
                    break;
                }
            }
        }
        c.merge_worker(&ws);
        out
    } else {
        let n_threads = match explicit_threads {
            Some(t) => (t as usize).clamp(2, 32).min(candidates.len()),
            None => (candidates.len() / PARALLEL_MIN_FILES).clamp(2, avail.min(8)),
        };
        let next_idx = AtomicUsize::new(0);
        let mut worker_stats: Vec<WorkerStats> =
            (0..n_threads).map(|_| WorkerStats::default()).collect();
        let mut worker_hits: Vec<Vec<FileResult>> = (0..n_threads).map(|_| Vec::new()).collect();

        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(n_threads - 1);
            let (stat0, stat_rest) = worker_stats.split_at_mut(1);
            let (hits0, hits_rest) = worker_hits.split_at_mut(1);
            for (ws_slot, hit_slot) in stat_rest.iter_mut().zip(hits_rest.iter_mut()) {
                let next_ref = &next_idx;
                let quiet_ref = &found_quiet;
                if let Ok(h) = std::thread::Builder::new()
                    .name("hyp-t0".into())
                    .stack_size(256 * 1024)
                    .spawn_scoped(scope, move || {
                        run_worker_loop(
                            plan, dirs, candidates, deadline, stop_quiet, next_ref, quiet_ref,
                            ws_slot, hit_slot,
                        );
                    })
                {
                    handles.push(h);
                }
            }
            // Main thread executes worker 0 directly (saves one thread spawn).
            run_worker_loop(
                plan,
                dirs,
                candidates,
                deadline,
                stop_quiet,
                &next_idx,
                &found_quiet,
                &mut stat0[0],
                &mut hits0[0],
            );
            for h in handles {
                let _ = h.join();
            }
        });
        for ws in &worker_stats {
            c.merge_worker(ws);
        }
        let mut all = Vec::new();
        for mut h in worker_hits {
            all.append(&mut h);
        }
        all
    };

    // Sort only the matched files (exact deterministic DFS component order).
    matched.sort_unstable_by(|a, b| a.path.components().cmp(b.path.components()));
    for hit in matched {
        push_matched_file(plan, c, hit);
        if c.stopped {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_worker_loop(
    plan: &Plan<'_>,
    dirs: &[PathBuf],
    candidates: &[CandidateEntry],
    deadline: Instant,
    stop_quiet: bool,
    next_idx: &AtomicUsize,
    found_quiet: &AtomicBool,
    ws: &mut WorkerStats,
    hits: &mut Vec<FileResult>,
) {
    let mut opener = DirOpener::new();
    let mut buf = Vec::with_capacity(INITIAL_READ_BUF);
    loop {
        if stop_quiet && found_quiet.load(Ordering::Relaxed) {
            break;
        }
        if Instant::now() >= deadline {
            ws.stopped = true;
            break;
        }
        let start = next_idx.fetch_add(WORK_BLOCK, Ordering::Relaxed);
        if start >= candidates.len() {
            break;
        }
        let stop = (start + WORK_BLOCK).min(candidates.len());
        for entry in &candidates[start..stop] {
            if stop_quiet && found_quiet.load(Ordering::Relaxed) {
                break;
            }
            if let Some(hit) = scan_candidate_entry(plan, dirs, entry, &mut opener, &mut buf, ws) {
                hits.push(hit);
                if stop_quiet {
                    found_quiet.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }
    }
}

fn read_file_into_buf(
    file: &mut File,
    plan: &Plan<'_>,
    buf: &mut Vec<u8>,
    ws: &mut WorkerStats,
) -> Option<usize> {
    if buf.capacity() > KEEP_BUF_CAP {
        buf.truncate(INITIAL_READ_BUF);
        buf.shrink_to(KEEP_BUF_CAP);
    }
    let max_size = plan.max_size as usize;
    let first_cap = (max_size.saturating_add(1)).min(INITIAL_READ_BUF);
    if buf.len() < first_cap {
        buf.resize(first_cap, 0);
    }
    let mut len = 0usize;
    let mut eof = false;
    while len < first_cap {
        match file.read(&mut buf[len..first_cap]) {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                ws.skipped_unreadable += 1;
                return None;
            }
        }
    }
    if len == 0 {
        ws.skipped_large += 1;
        return None;
    }
    if len > max_size {
        ws.skipped_large += 1;
        return None;
    }
    if !eof {
        // File is >= 64 KiB: check fstat size & binary NUL before reading further.
        if let Ok(md) = file.metadata()
            && md.len() > plan.max_size
        {
            ws.skipped_large += 1;
            return None;
        }
        let head = &buf[..len];
        let is_utf16 = head.starts_with(&[0xFF, 0xFE]) || head.starts_with(&[0xFE, 0xFF]);
        if !is_utf16 && !plan.o.binary && memchr(0, &head[..len.min(PROBE)]).is_some() {
            ws.skipped_binary += 1;
            return None;
        }
        let cap_limit = max_size.saturating_add(1);
        while len < cap_limit {
            let next_end = (len + INITIAL_READ_BUF).min(cap_limit);
            if buf.len() < next_end {
                buf.resize(next_end, 0);
            }
            let mut got = 0usize;
            while len + got < next_end {
                match file.read(&mut buf[len + got..next_end]) {
                    Ok(0) => {
                        len += got;
                        eof = true;
                        break;
                    }
                    Ok(n) => got += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        ws.skipped_unreadable += 1;
                        return None;
                    }
                }
            }
            if eof {
                break;
            }
            len += got;
        }
        if len > max_size {
            ws.skipped_large += 1;
            return None;
        }
    }
    Some(len)
}

fn scan_candidate_entry(
    plan: &Plan<'_>,
    dirs: &[PathBuf],
    entry: &CandidateEntry,
    opener: &mut DirOpener,
    buf: &mut Vec<u8>,
    ws: &mut WorkerStats,
) -> Option<FileResult> {
    let mut file = match opener.open_candidate(dirs, entry.dir_idx, &entry.name) {
        Ok(f) => f,
        Err(_) => {
            ws.skipped_unreadable += 1;
            return None;
        }
    };
    let mut cached_mtime: Option<i64> = None;
    if let Some(min_mtime) = plan.o.mtime_min {
        let mtime = file
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64);
        if mtime.is_none_or(|m| m < min_mtime) {
            return None;
        }
        cached_mtime = mtime;
    }
    ws.candidates += 1;
    let size = read_file_into_buf(&mut file, plan, buf, ws)?;
    let data = &buf[..size];
    let is_utf16 = data.starts_with(&[0xFF, 0xFE]) || data.starts_with(&[0xFE, 0xFF]);
    if !is_utf16 && !plan.o.binary && memchr(0, &data[..size.min(PROBE)]).is_some() {
        ws.skipped_binary += 1;
        return None;
    }
    ws.scanned += 1;
    ws.bytes_read += size as u64;

    let redacted = plan.redact && is_secret_file(&entry.name.to_string_lossy());
    let (count, hits) = scan_bytes(plan, data, is_utf16, redacted);
    let selected = if plan.o.files_without_match {
        count == 0
    } else {
        count > 0
    };
    if !selected {
        return None;
    }
    if plan.needs_file_meta && cached_mtime.is_none() {
        cached_mtime = file
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64);
    }
    Some(FileResult {
        path: dirs[entry.dir_idx as usize].join(&entry.name),
        size: size as u64,
        mtime: cached_mtime,
        count,
        hits,
        redacted,
    })
}

fn scan_explicit_file(
    plan: &Plan<'_>,
    path: &Path,
    meta: &fs::Metadata,
    buf: &mut Vec<u8>,
    ws: &mut WorkerStats,
) -> Option<FileResult> {
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);
    if let Some(min) = plan.o.mtime_min
        && mtime.is_none_or(|m| m < min)
    {
        return None;
    }
    ws.candidates += 1;
    let size = meta.len();
    if size == 0 || size > plan.max_size {
        ws.skipped_large += 1;
        return None;
    }
    let mut file = match open_no_follow(path) {
        Ok(f) => f,
        Err(_) => {
            ws.skipped_unreadable += 1;
            return None;
        }
    };
    let read_size = read_file_into_buf(&mut file, plan, buf, ws)?;
    let data = &buf[..read_size];
    let is_utf16 = data.starts_with(&[0xFF, 0xFE]) || data.starts_with(&[0xFE, 0xFF]);
    if !is_utf16 && !plan.o.binary && memchr(0, &data[..read_size.min(PROBE)]).is_some() {
        ws.skipped_binary += 1;
        return None;
    }
    ws.scanned += 1;
    ws.bytes_read += read_size as u64;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let redacted =
        plan.redact && (is_secret_file(&name) || crate::slice::classify_sensitive_file(path));
    let (count, hits) = scan_bytes(plan, data, is_utf16, redacted);
    let selected = if plan.o.files_without_match {
        count == 0
    } else {
        count > 0
    };
    if !selected {
        return None;
    }
    Some(FileResult {
        path: path.to_path_buf(),
        size: read_size as u64,
        mtime,
        count,
        hits,
        redacted,
    })
}

/// Scans raw file bytes directly without UTF-8 validation or line splitting on non-matching files.
fn scan_bytes(plan: &Plan<'_>, buf: &[u8], is_utf16: bool, redacted: bool) -> (u64, Vec<Hit>) {
    if is_utf16 {
        let big = buf[0] == 0xFE;
        let units = buf[2..].as_chunks::<2>().0.iter().map(|&pair| {
            if big {
                u16::from_be_bytes(pair)
            } else {
                u16::from_le_bytes(pair)
            }
        });
        let text: String = char::decode_utf16(units)
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        return scan_text(plan, &text, redacted);
    }

    let o = plan.o;
    // Ultra-fast whole-buffer SIMD path for literal / promoted-alternation queries without -v.
    if plan.matcher.whole_buf_safe && !o.invert {
        if o.files_without_match {
            return if plan.matcher.find_valid_literal_bytes(buf, 0).is_some() {
                (1, Vec::new())
            } else {
                (0, Vec::new())
            };
        }
        let Some((first_s, first_e)) = plan.matcher.find_valid_literal_bytes(buf, 0) else {
            return (0, Vec::new());
        };
        if o.output == Output::Files {
            return (1, Vec::new());
        }
        let want_lines = o.output == Output::Matches && !redacted;
        if !want_lines {
            // Fast raw-byte count-only loop: jump past each matched line via SIMD memchr(b'\n').
            let mut count = 1u64;
            let mut pos = match memchr(b'\n', &buf[first_e..]) {
                Some(nl) => first_e + nl + 1,
                None => return (count, Vec::new()),
            };
            while pos < buf.len() {
                let Some((_, e)) = plan.matcher.find_valid_literal_bytes(buf, pos) else {
                    break;
                };
                count += 1;
                pos = match memchr(b'\n', &buf[e..]) {
                    Some(nl) => e + nl + 1,
                    None => break,
                };
            }
            return (count, Vec::new());
        }
        if plan.before == 0 && plan.after == 0 && !o.only_matching {
            return scan_bytes_matches_no_ctx(plan, buf, first_s, first_e);
        }
    }

    // Regex pre-check on whole buffer before line splitting (avoids Vec<&str> on non-matching files).
    // Guard G1-156B: bypass shortcut if pattern overrides inline flags (`(?-`) or buffer has bare `\r`.
    if let Kind::Regex(re) = &plan.matcher.kind
        && plan.matcher.regex_precheck_safe
        && !o.invert
        && !o.files_without_match
        && !o.line_regexp
        && !(memchr(b'\r', buf).is_some() && memchr(b'\n', buf).is_none())
        && let Ok(text) = std::str::from_utf8(buf)
        && !re.is_match(text)
    {
        return (0, Vec::new());
    }

    match std::str::from_utf8(buf) {
        Ok(text) => scan_text(plan, text, redacted),
        Err(_) => {
            let owned = String::from_utf8_lossy(buf);
            scan_text(plan, &owned, redacted)
        }
    }
}

/// Zero-copy matched-line extractor when `before == 0 && after == 0 && !only_matching`.
/// Decodes and clips ONLY the lines that matched (typically 1..=3 lines per matching file).
fn scan_bytes_matches_no_ctx(
    plan: &Plan<'_>,
    buf: &[u8],
    first_s: usize,
    first_e: usize,
) -> (u64, Vec<Hit>) {
    let mut count = 0u64;
    let mut hits: Vec<Hit> = Vec::new();
    let mut prev_pos = 0usize;
    let mut prev_line = 1u64;
    let mut cur = Some((first_s, first_e));

    while let Some((s, e)) = cur {
        count += 1;
        let le_nl = memchr(b'\n', &buf[e..]).map(|p| e + p);
        let next_pos = le_nl.map_or(buf.len(), |p| p + 1);

        if (hits.len() as u64) < plan.per_file {
            let ls = memrchr(b'\n', &buf[..s]).map_or(0, |p| p + 1);
            let line_num = prev_line + memchr_iter(b'\n', &buf[prev_pos..ls]).count() as u64;
            let mut le = le_nl.unwrap_or(buf.len());
            if le > ls && buf[le - 1] == b'\r' {
                le -= 1;
            }
            let line_slice = &buf[ls..le];
            let line_str = String::from_utf8_lossy(line_slice);
            let col = s.saturating_sub(ls);
            let first_end_in_line = e.saturating_sub(ls).min(line_str.len());
            hits.push(Hit {
                line: line_num,
                col: col as u64 + 1,
                text: clip(&line_str, col, plan.max_chars),
                before: Vec::new(),
                after: Vec::new(),
            });
            if plan.per_file_auto
                && line_str.len() > plan.max_chars.max(LONG_LINE_MULTI_WINDOW_MIN_BYTES)
            {
                let long_cap = plan.per_file.max(MAX_LONG_LINE_WINDOWS);
                let mut line_windows = 1u64;
                let mut cover_end = first_end_in_line.saturating_add(plan.max_chars / 2);
                let mut from = first_end_in_line.max(col + 1);
                while from < line_str.len() && !line_str.is_char_boundary(from) {
                    from += 1;
                }
                while line_windows < MAX_LONG_LINE_WINDOWS
                    && from < line_str.len()
                    && (hits.len() as u64) < long_cap
                {
                    let Some((ns, ne)) = plan.matcher.find_at(&line_str, from) else {
                        break;
                    };
                    if ns >= line_str.len() {
                        break;
                    }
                    let ne = ne.min(line_str.len());
                    if ne > cover_end {
                        hits.push(Hit {
                            line: line_num,
                            col: ns as u64 + 1,
                            text: clip(&line_str, ns, plan.max_chars),
                            before: Vec::new(),
                            after: Vec::new(),
                        });
                        cover_end = ne.saturating_add(plan.max_chars / 2);
                        line_windows += 1;
                    }
                    let mut next = ne.max(ns + 1);
                    while next < line_str.len() && !line_str.is_char_boundary(next) {
                        next += 1;
                    }
                    from = next;
                }
            }
            prev_pos = next_pos;
            prev_line = line_num + 1;
        } else {
            // Line quota filled: count remaining matching lines without decoding text or line nums.
            let mut pos = next_pos;
            while pos < buf.len() {
                let Some((_, ne)) = plan.matcher.find_valid_literal_bytes(buf, pos) else {
                    break;
                };
                count += 1;
                pos = match memchr(b'\n', &buf[ne..]) {
                    Some(nl) => ne + nl + 1,
                    None => break,
                };
            }
            break;
        }

        if next_pos >= buf.len() {
            break;
        }
        cur = plan.matcher.find_valid_literal_bytes(buf, next_pos);
    }

    (count, hits)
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
        let (first_s, first_e) = first.unwrap_or((0, 0));
        hits.push(Hit {
            line: number,
            col: first_s as u64 + 1,
            text: clip(line, first_s, plan.max_chars),
            before,
            after,
        });
        if !o.invert
            && plan.per_file_auto
            && line.len() > plan.max_chars.max(LONG_LINE_MULTI_WINDOW_MIN_BYTES)
        {
            let long_cap = plan.per_file.max(MAX_LONG_LINE_WINDOWS);
            let mut line_windows = 1u64;
            let mut cover_end = first_e.saturating_add(plan.max_chars / 2);
            let mut from = first_e.max(first_s + 1);
            while from < line.len() && !line.is_char_boundary(from) {
                from += 1;
            }
            while line_windows < MAX_LONG_LINE_WINDOWS
                && from < line.len()
                && (hits.len() as u64) < long_cap
            {
                let Some((ns, ne)) = plan.matcher.find_at(line, from) else {
                    break;
                };
                if ns >= line.len() {
                    break;
                }
                let ne = ne.min(line.len());
                if ne > cover_end {
                    hits.push(Hit {
                        line: number,
                        col: ns as u64 + 1,
                        text: clip(line, ns, plan.max_chars),
                        before: Vec::new(),
                        after: Vec::new(),
                    });
                    cover_end = ne.saturating_add(plan.max_chars / 2);
                    line_windows += 1;
                }
                let mut next = ne.max(ns + 1);
                while next < line.len() && !line.is_char_boundary(next) {
                    next += 1;
                }
                from = next;
            }
        }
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
            let mut line_hit_counts: BTreeMap<u64, usize> = BTreeMap::new();
            for h in &f.hits {
                *line_hit_counts.entry(h.line).or_insert(0) += 1;
            }
            let mut merged: BTreeMap<(u64, u32), (bool, String)> = BTreeMap::new();
            let mut sub_seq: BTreeMap<u64, u32> = BTreeMap::new();
            for h in &f.hits {
                let first = h.line - h.before.len() as u64;
                for (k, t) in h.before.iter().enumerate() {
                    let ctx_ln = first + k as u64;
                    if !line_hit_counts.contains_key(&ctx_ln) {
                        merged
                            .entry((ctx_ln, 0))
                            .or_insert_with(|| (false, t.trim().to_owned()));
                    }
                }
                let multi_on_line = line_hit_counts.get(&h.line).copied().unwrap_or(0) > 1;
                let trimmed = h.text.trim();
                let formatted = if multi_on_line || h.col > 480 {
                    let prefix = if trimmed.starts_with("...") {
                        format!("[col={}] ... ", h.col)
                    } else {
                        format!("[col={}] ", h.col)
                    };
                    let rest = trimmed
                        .strip_prefix("...")
                        .map(str::trim_start)
                        .unwrap_or(trimmed);
                    let budget = plan
                        .max_chars
                        .saturating_sub(prefix.chars().count())
                        .max(16);
                    let rest_chars = rest.chars().count();
                    if rest_chars <= budget {
                        format!("{prefix}{rest}")
                    } else if let Some(core) = rest.strip_suffix("...") {
                        let keep = budget.saturating_sub(3).max(1);
                        let kept: String = core.chars().take(keep).collect();
                        format!("{prefix}{kept}...")
                    } else {
                        let skip = rest_chars.saturating_sub(budget);
                        let kept: String = rest.chars().skip(skip).collect();
                        format!("{prefix}{kept}")
                    }
                } else {
                    trimmed.to_owned()
                };
                let seq = sub_seq.entry(h.line).or_insert(0);
                *seq += 1;
                merged.insert((h.line, *seq), (true, formatted));
                for (k, t) in h.after.iter().enumerate() {
                    let ctx_ln = h.line + 1 + k as u64;
                    if !line_hit_counts.contains_key(&ctx_ln) {
                        merged
                            .entry((ctx_ln, 0))
                            .or_insert_with(|| (false, t.trim().to_owned()));
                    }
                }
            }
            let lines: Vec<Value> = merged
                .into_iter()
                .map(|((n, _), (is_match, t))| {
                    format!("{n}{}{t}", if is_match { ':' } else { '-' }).into()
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
        let len = estimate_json_len(&tuple) + 1;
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
                let l = estimate_json_len(&line) + 1;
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

#[inline]
fn estimate_json_len(v: &Value) -> usize {
    match v {
        Value::String(s) => s.len() + 2,
        Value::Number(_) => 6,
        Value::Bool(b) => {
            if *b {
                4
            } else {
                5
            }
        }
        Value::Null => 4,
        Value::Array(arr) => 2 + arr.iter().map(|e| estimate_json_len(e) + 1).sum::<usize>(),
        Value::Object(map) => {
            2 + map
                .iter()
                .map(|(k, val)| k.len() + 4 + estimate_json_len(val))
                .sum::<usize>()
        }
    }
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
    fn gitignore_and_parallel_small_tree_parity() {
        let f = Fixture::new("gitignore-par");
        fs::create_dir_all(f.0.join(".git/info")).unwrap();
        f.write(".git/info/exclude", b"*.local.tmp\n");
        f.write(
            ".gitignore",
            b"generated/\n!generated/checked_in.rs\ngen_star/*\n!gen_star/kept.rs\n*.log\n/root_only.txt\n",
        );
        f.write("src/sub0/.gitignore", b"local_scratch/\n*.bak\n");
        f.write("generated/auto.rs", b"PARITY_TOKEN\n");
        f.write("generated/checked_in.rs", b"PARITY_TOKEN\n");
        f.write("gen_star/drop.rs", b"PARITY_TOKEN\n");
        f.write("gen_star/kept.rs", b"PARITY_TOKEN\n");
        f.write("debug.log", b"PARITY_TOKEN\n");
        f.write("cache.local.tmp", b"PARITY_TOKEN\n");
        f.write("root_only.txt", b"PARITY_TOKEN\n");
        f.write("src/root_only.txt", b"PARITY_TOKEN\n");
        f.write("src/sub0/local_scratch/x.rs", b"PARITY_TOKEN\n");
        f.write("src/sub0/old.bak", b"PARITY_TOKEN\n");
        // Seed >100 files to exercise parallel worker path too.
        for i in 0..110 {
            let body: &[u8] = if i == 5 || i == 95 {
                b"fn f() {\n    let _ = PARITY_TOKEN;\n}\n"
            } else {
                b"fn noop() {}\n"
            };
            f.write(&format!("src/mod_{i:03}.rs"), body);
        }
        let s = f.s();
        let r = search(&opts(&["PARITY_TOKEN", &s]), &f.0).unwrap();
        assert_eq!(
            names(&r),
            ["kept.rs", "mod_005.rs", "mod_095.rs", "root_only.txt"]
        );
        assert_eq!(r["total_matching_files"], 4);
        assert_eq!(r["total_matches"], 4);

        // `--no-ignore` bypasses `.gitignore` / `.git/info/exclude`.
        let r_all = search(&opts(&["--no-ignore", "PARITY_TOKEN", &s]), &f.0).unwrap();
        assert!(r_all["total_matching_files"].as_u64().unwrap() >= 10);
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

    #[test]
    fn single_line_json_multi_window_and_include_secrets_override_work_in_tier0() {
        let f = Fixture::new("w41-138");
        let fake_hf = concat!("hf_", "0000111122223333444455556666777788");
        let mut json_line = String::with_capacity(22_000);
        json_line.push_str("{\"meta\":\"v1\",\"pad\":\"");
        json_line.push_str(&"x".repeat(16));
        json_line.push_str("\",\"api_key\":\"placeholder\",\"mid\":\"");
        json_line.push_str(&"a".repeat(14_750));
        json_line.push_str("\",\"token\":\"");
        json_line.push_str(fake_hf);
        json_line.push_str("\",\"tail\":\"");
        json_line.push_str(&"z".repeat(6_500));
        json_line.push_str("\"}\n");
        f.write("bundle.json", json_line.as_bytes());
        f.write("my-secret.txt", format!("HF_TOKEN={fake_hf}\n").as_bytes());
        let s = f.s();

        // Default agent mode: bundle.json returns BOTH col=40 and col=14820 windows, while
        // `my-secret.txt` remains redacted to `<redacted-secret-file>`.
        let rep = search(
            &opts(&["-a", "-E", "api_key|hf_[A-Za-z0-9]{20,}", &s]),
            &f.0,
        )
        .unwrap();
        let tuples = rep["f"].as_array().unwrap();
        let bundle = tuples
            .iter()
            .find(|t| t[0] == "bundle.json")
            .expect("bundle.json hit");
        let rows = bundle[2].as_array().unwrap();
        assert_eq!(rows.len(), 2, "expected 2 windows on 21 KiB line: {rows:?}");
        assert!(rows[0].as_str().unwrap().contains("[col="));
        assert!(rows[0].as_str().unwrap().contains("api_key"));
        assert!(rows[1].as_str().unwrap().contains("[col=14"));
        assert!(rows[1].as_str().unwrap().contains(fake_hf));

        let sec_def = tuples
            .iter()
            .find(|t| t[0] == "my-secret.txt")
            .expect("my-secret.txt hit");
        assert_eq!(sec_def[2], json!([REDACTED]));

        // Explicit `--include-secrets` disables credential-file redaction for authorized audits.
        let rep_inc = search(
            &opts(&[
                "-a",
                "--include-secrets",
                "-E",
                "api_key|hf_[A-Za-z0-9]{20,}",
                &s,
            ]),
            &f.0,
        )
        .unwrap();
        let sec_inc = rep_inc["f"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t[0] == "my-secret.txt")
            .expect("my-secret.txt unredacted hit");
        assert!(
            sec_inc[2][0].as_str().unwrap().contains(fake_hf),
            "{sec_inc:?}"
        );
    }

    #[test]
    fn issue_156_multiline_regex_anchors_and_crlf_match_lines_past_line_one() {
        let f = Fixture::new("w44-156");
        f.write(
            "mod.py",
            b"# module header\ndef alpha(x):\n    return x\nclass Beta:\n    pass\n",
        );
        f.write(
            "defs.h",
            b"/* header */\nint keep = 1;\n#define MAX_SLOTS 64\n",
        );
        f.write("win.txt", b"first line\r\nsecond foo\r\nthird bar\r\n");
        let s = f.s();

        let py_rep = search(&opts(&["-E", "^def |^class ", &s]), &f.0).unwrap();
        assert_eq!(py_rep["total_matching_files"], 1, "{py_rep}");
        assert_eq!(py_rep["total_matches"], 2, "{py_rep}");
        assert_eq!(names(&py_rep), ["mod.py"]);

        let c_rep = search(&opts(&["-E", "^#define", &s]), &f.0).unwrap();
        assert_eq!(c_rep["total_matching_files"], 1, "{c_rep}");
        assert_eq!(c_rep["total_matches"], 1, "{c_rep}");
        assert_eq!(names(&c_rep), ["defs.h"]);

        let crlf_rep = search(&opts(&["-E", "foo$", &s]), &f.0).unwrap();
        assert_eq!(crlf_rep["total_matching_files"], 1, "{crlf_rep}");
        assert_eq!(crlf_rep["total_matches"], 1, "{crlf_rep}");
        assert_eq!(names(&crlf_rep), ["win.txt"]);

        // Guard G1-156B: inline `(?-m)` disables multiline inside pattern; per-line scan still matches line 2.
        let inline_rep = search(&opts(&["-E", "(?-m)^def ", &s]), &f.0).unwrap();
        assert_eq!(inline_rep["total_matching_files"], 1, "{inline_rep}");
        assert_eq!(inline_rep["total_matches"], 1, "{inline_rep}");
        assert_eq!(names(&inline_rep), ["mod.py"]);
    }
}
