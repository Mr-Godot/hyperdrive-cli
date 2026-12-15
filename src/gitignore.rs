//! Fast standalone `.gitignore` / `.ignore` / `.git/info/exclude` matcher for Tier 0 walks.
//!
//! Matches `git` and `ripgrep` default behavior with zero extra `stat` syscalls during directory
//! traversal: callers pass the flags observed from `read_dir` (`has_git`, `has_gitignore`,
//! `has_ignore`) when descending into each subdirectory.

use std::fs;
#[cfg(not(unix))]
use std::path::Component;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
enum PatternKind {
    ExactName(Vec<u8>),
    SuffixName(Vec<u8>),
    PrefixName(Vec<u8>),
    ExactRel(Vec<u8>),
    RelDirectChild(Vec<u8>),
    Glob { pat: Vec<u8>, anchored: bool },
}

#[derive(Clone, Debug)]
struct Rule {
    negated: bool,
    dir_only: bool,
    kind: PatternKind,
}

impl Rule {
    fn parse(raw_line: &str) -> Option<Self> {
        let mut line = raw_line.trim_end_matches('\r');
        let bytes = line.as_bytes();
        let mut end = bytes.len();
        while end > 0 && bytes[end - 1] == b' ' {
            let mut bs = 0usize;
            let mut j = end - 1;
            while j > 0 && bytes[j - 1] == b'\\' {
                bs += 1;
                j -= 1;
            }
            if (bs & 1) == 1 {
                break;
            }
            end -= 1;
        }
        line = &line[..end];
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let mut negated = false;
        let mut rest = line;
        if let Some(after) = rest.strip_prefix('!') {
            negated = true;
            rest = after;
        } else if rest.starts_with("\\#") || rest.starts_with("\\!") {
            rest = &rest[1..];
        }
        if rest.is_empty() {
            return None;
        }
        let dir_only = rest.ends_with('/');
        if dir_only {
            rest = rest.trim_end_matches('/');
            if rest.is_empty() {
                return None;
            }
        }
        let leading_slash = rest.starts_with('/');
        if leading_slash {
            rest = rest.trim_start_matches('/');
            if rest.is_empty() {
                return None;
            }
        }
        let unescaped = unescape_pattern(rest.as_bytes());
        if unescaped.is_empty() {
            return None;
        }
        let anchored = leading_slash || unescaped.contains(&b'/');
        let kind = compile_kind(unescaped, anchored);
        Some(Self {
            negated,
            dir_only,
            kind,
        })
    }

    #[inline]
    fn matches(&self, name: &[u8], rel: &[u8], is_dir: bool) -> bool {
        if self.dir_only && !is_dir {
            return false;
        }
        match &self.kind {
            PatternKind::ExactName(p) => name == p.as_slice(),
            PatternKind::SuffixName(suf) => name.ends_with(suf.as_slice()),
            PatternKind::PrefixName(pre) => name.starts_with(pre.as_slice()),
            PatternKind::ExactRel(p) => rel == p.as_slice(),
            PatternKind::RelDirectChild(dir_prefix) => {
                rel.starts_with(dir_prefix.as_slice())
                    && !rel[dir_prefix.len()..].is_empty()
                    && !rel[dir_prefix.len()..].contains(&b'/')
            }
            PatternKind::Glob { pat, anchored } => {
                if *anchored {
                    glob_bytes(pat, rel)
                } else {
                    glob_bytes(pat, name)
                }
            }
        }
    }
}

fn unescape_pattern(raw: &[u8]) -> Vec<u8> {
    if !raw.contains(&b'\\') {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 1 < raw.len() {
            out.push(raw[i + 1]);
            i += 2;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

fn has_glob_meta(b: &[u8]) -> bool {
    b.iter().any(|&c| matches!(c, b'*' | b'?' | b'['))
}

fn compile_kind(pat: Vec<u8>, anchored: bool) -> PatternKind {
    if !anchored {
        if !has_glob_meta(&pat) {
            return PatternKind::ExactName(pat);
        }
        if pat.starts_with(b"*") && !pat.starts_with(b"**") && !has_glob_meta(&pat[1..]) {
            return PatternKind::SuffixName(pat[1..].to_vec());
        }
        if pat.ends_with(b"*") && !pat.ends_with(b"**") && !has_glob_meta(&pat[..pat.len() - 1]) {
            return PatternKind::PrefixName(pat[..pat.len() - 1].to_vec());
        }
        return PatternKind::Glob {
            pat,
            anchored: false,
        };
    }
    if !has_glob_meta(&pat) {
        return PatternKind::ExactRel(pat);
    }
    if let Some(prefix) = pat.strip_suffix(b"/*")
        && !has_glob_meta(prefix)
    {
        let mut dir_prefix = Vec::with_capacity(prefix.len() + 1);
        dir_prefix.extend_from_slice(prefix);
        dir_prefix.push(b'/');
        return PatternKind::RelDirectChild(dir_prefix);
    }
    PatternKind::Glob {
        pat,
        anchored: true,
    }
}

fn glob_bytes(p: &[u8], t: &[u8]) -> bool {
    let mut pi = 0usize;
    let mut ti = 0usize;
    while pi < p.len() {
        match p[pi] {
            b'*' => {
                if pi + 1 < p.len() && p[pi + 1] == b'*' {
                    let mut rest = &p[pi + 2..];
                    if rest.first() == Some(&b'/') {
                        if glob_bytes(&rest[1..], &t[ti..]) {
                            return true;
                        }
                        rest = &rest[1..];
                        let mut k = ti;
                        while k < t.len() {
                            if t[k] == b'/' && glob_bytes(rest, &t[k + 1..]) {
                                return true;
                            }
                            k += 1;
                        }
                        return false;
                    }
                    if rest.is_empty() {
                        return true;
                    }
                    for k in ti..=t.len() {
                        if glob_bytes(rest, &t[k..]) {
                            return true;
                        }
                    }
                    return false;
                }
                let rest = &p[pi + 1..];
                let mut k = ti;
                loop {
                    if glob_bytes(rest, &t[k..]) {
                        return true;
                    }
                    if k >= t.len() || t[k] == b'/' {
                        return false;
                    }
                    k += 1;
                }
            }
            b'?' => {
                if ti >= t.len() || t[ti] == b'/' {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
            b'[' => {
                let mut end = pi + 1;
                if end < p.len() && matches!(p[end], b'!' | b'^') {
                    end += 1;
                }
                if end < p.len() && p[end] == b']' {
                    end += 1;
                }
                while end < p.len() && p[end] != b']' {
                    end += 1;
                }
                if end >= p.len() {
                    if ti >= t.len() || t[ti] != b'[' {
                        return false;
                    }
                    pi += 1;
                    ti += 1;
                    continue;
                }
                if ti >= t.len() || t[ti] == b'/' {
                    return false;
                }
                let ch = t[ti];
                let mut set = &p[pi + 1..end];
                let negate = if let Some(first) = set.first()
                    && (*first == b'!' || *first == b'^')
                {
                    set = &set[1..];
                    true
                } else {
                    false
                };
                let mut hit = false;
                let mut s = 0;
                while s < set.len() {
                    if s + 2 < set.len() && set[s + 1] == b'-' {
                        hit |= set[s] <= ch && ch <= set[s + 2];
                        s += 3;
                    } else {
                        hit |= set[s] == ch;
                        s += 1;
                    }
                }
                if hit == negate {
                    return false;
                }
                pi = end + 1;
                ti += 1;
            }
            b => {
                if ti >= t.len() || t[ti] != b {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
        }
    }
    ti == t.len()
}

struct RuleFile {
    base_dir: PathBuf,
    rules: Vec<Rule>,
    has_anchored: bool,
}

impl RuleFile {
    fn load(base_dir: PathBuf, file_path: &Path) -> Option<Self> {
        let content = fs::read_to_string(file_path).ok()?;
        let rules: Vec<Rule> = content.lines().filter_map(Rule::parse).collect();
        if rules.is_empty() {
            return None;
        }
        let has_anchored = rules.iter().any(|r| {
            matches!(
                r.kind,
                PatternKind::ExactRel(_)
                    | PatternKind::RelDirectChild(_)
                    | PatternKind::Glob { anchored: true, .. }
            )
        });
        Some(Self {
            base_dir,
            rules,
            has_anchored,
        })
    }

    #[inline]
    fn evaluate(&self, path: &Path, name: &[u8], is_dir: bool) -> Option<bool> {
        let mut rel_buf: Option<Vec<u8>> = None;
        for rule in self.rules.iter().rev() {
            let needs_rel = self.has_anchored
                && matches!(
                    rule.kind,
                    PatternKind::ExactRel(_)
                        | PatternKind::RelDirectChild(_)
                        | PatternKind::Glob { anchored: true, .. }
                );
            let rel: &[u8] = if needs_rel {
                rel_buf
                    .get_or_insert_with(|| normalized_rel_bytes(path, &self.base_dir))
                    .as_slice()
            } else {
                b""
            };
            if rule.matches(name, rel, is_dir) {
                return Some(!rule.negated);
            }
        }
        None
    }
}

fn normalized_rel_bytes(path: &Path, base: &Path) -> Vec<u8> {
    let Ok(stripped) = path.strip_prefix(base) else {
        return Vec::new();
    };
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        stripped.as_os_str().as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        let mut out = Vec::new();
        for (idx, comp) in stripped.components().enumerate() {
            if let Component::Normal(s) = comp {
                if idx > 0 {
                    out.push(b'/');
                }
                out.extend_from_slice(s.to_string_lossy().as_bytes());
            }
        }
        out
    }
}

/// Push/pop stack of `.gitignore` / `.ignore` / `.git/info/exclude` rules aligned to recursive
/// directory traversal in Tier 0.
pub(crate) struct IgnoreStack {
    files: Vec<RuleFile>,
    in_git_depth: Vec<bool>,
}

/// Checkpoint returned by [`IgnoreStack::enter_dir`] so [`IgnoreStack::leave_dir`] pops cleanly.
pub(crate) struct DirFrame {
    prev_len: usize,
}

impl IgnoreStack {
    /// Initializes the stack for `scope`, loading ancestor `.git/info/exclude`, `.gitignore` (when
    /// inside a git repo), and `.ignore` rules from the repo root down to `scope`'s parent.
    /// `scope` itself is loaded via `enter_dir` during `walk()` using `read_dir` entries.
    pub(crate) fn for_scope(scope: &Path) -> Self {
        let git_root = find_git_root(scope);
        let in_git = git_root.is_some();
        let mut files = Vec::new();
        if let Some(ref gr) = git_root {
            let exclude_path = gr.join(".git").join("info").join("exclude");
            if let Some(rf) = RuleFile::load(gr.clone(), &exclude_path) {
                files.push(rf);
            }
            // Load ancestor directories strictly ABOVE `scope` (scope itself is loaded by enter_dir).
            let mut ancestors: Vec<PathBuf> = Vec::new();
            let mut cur = scope.parent();
            if scope != gr.as_path() {
                while let Some(d) = cur {
                    ancestors.push(d.to_path_buf());
                    if d == gr.as_path() {
                        break;
                    }
                    cur = d.parent();
                }
            }
            ancestors.reverse();
            for dir in ancestors {
                if let Some(rf) = RuleFile::load(dir.clone(), &dir.join(".gitignore")) {
                    files.push(rf);
                }
                if let Some(rf) = RuleFile::load(dir.clone(), &dir.join(".ignore")) {
                    files.push(rf);
                }
            }
        }
        Self {
            files,
            in_git_depth: vec![in_git],
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Pushes any rule files discovered directly in `dir`'s `read_dir` listing (0 extra `stat`s).
    pub(crate) fn enter_dir(
        &mut self,
        dir: &Path,
        has_git: bool,
        has_gitignore: bool,
        has_ignore: bool,
    ) -> DirFrame {
        let prev_len = self.files.len();
        let parent_in_git = *self.in_git_depth.last().unwrap_or(&false);
        let in_git = parent_in_git || has_git;
        self.in_git_depth.push(in_git);
        if has_git
            && !parent_in_git
            && let Some(rf) = RuleFile::load(
                dir.to_path_buf(),
                &dir.join(".git").join("info").join("exclude"),
            )
        {
            self.files.push(rf);
        }
        if in_git
            && has_gitignore
            && let Some(rf) = RuleFile::load(dir.to_path_buf(), &dir.join(".gitignore"))
        {
            self.files.push(rf);
        }
        if has_ignore && let Some(rf) = RuleFile::load(dir.to_path_buf(), &dir.join(".ignore")) {
            self.files.push(rf);
        }
        DirFrame { prev_len }
    }

    pub(crate) fn leave_dir(&mut self, frame: DirFrame) {
        self.files.truncate(frame.prev_len);
        self.in_git_depth.pop();
    }

    #[inline]
    pub(crate) fn is_ignored(&self, path: &Path, name: &[u8], is_dir: bool) -> bool {
        for rf in self.files.iter().rev() {
            if let Some(ignored) = rf.evaluate(path, name, is_dir) {
                return ignored;
            }
        }
        false
    }
}

fn find_git_root(scope: &Path) -> Option<PathBuf> {
    let mut cur = Some(scope);
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}
