pub mod blast;
mod branch_quota;
pub mod brief;
pub mod claude_hook;
pub mod client;
pub mod compound;
pub mod context_enrich;
pub mod debug_log;
pub mod epistemic_cert;
mod format;
mod gitignore;
mod grep;
pub use grep::looks_like_regex;
mod idiom_absorb;
pub mod impact;
mod multi_scope;
pub mod pack;
pub mod patch_check;
pub mod patch_verify;
pub mod post_compact;
pub mod rename;
pub mod run_compress;
pub mod savings;
pub mod session_dedup;
mod setup;
pub mod skeleton_map;
pub mod slice;
mod sym_fusion;
pub mod template_fold;
mod tier0;
pub mod toon_sigil;
pub mod trace_diag;
pub mod wire;
pub mod xray_context;
mod zero_hit_rescue;

use serde_json::{Value, json};
use std::env;
use std::fs;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Component, Path, PathBuf};

const DEFAULT_LIMIT: u64 = 50;
const MAX_LIMIT: u64 = 2_000;
const DEFAULT_AGENT_ARTIFACTS: [&str; 4] = ["target", "dist", ".venv", "__pycache__"];

pub(crate) fn prog_name_from_arg0(raw: &str) -> &'static str {
    let stem = Path::new(raw)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("hd");
    if stem.eq_ignore_ascii_case("hgrep") {
        "hgrep"
    } else if stem.eq_ignore_ascii_case("hfind") {
        "hfind"
    } else if stem.eq_ignore_ascii_case("hyp") {
        "hyp"
    } else {
        "hd"
    }
}

fn invoked_prog_name() -> &'static str {
    let raw = env::args().next().unwrap_or_default();
    prog_name_from_arg0(&raw)
}

/// True when `e` represents a closed downstream stdout/IPC pipe (`EPIPE` / Windows pipe close).
pub fn is_broken_pipe_err(e: &io::Error) -> bool {
    if e.kind() == io::ErrorKind::BrokenPipe {
        return true;
    }
    #[cfg(unix)]
    if e.raw_os_error() == Some(32) {
        return true;
    }
    #[cfg(windows)]
    if matches!(e.raw_os_error(), Some(109 | 232)) {
        return true;
    }
    false
}

/// True when a stringified error message represents a `BrokenPipe` write failure.
pub fn is_broken_pipe_msg(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("broken pipe")
        || lower.contains("os error 32")
        || lower.contains("os error 109")
        || lower.contains("os error 232")
        || lower.contains("the pipe is being closed")
        || lower.contains("the pipe has been ended")
}

/// Writes a single line to stdout with checked `BrokenPipe` handling (exits cleanly with `Ok(0)`
/// and zero stderr on closed pipe instead of panicking like `println!`).
#[allow(dead_code)]
pub(crate) fn write_stdout_line(s: &str) -> Result<i32, String> {
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    let res = lock
        .write_all(s.as_bytes())
        .and_then(|()| lock.write_all(b"\n"))
        .and_then(|()| lock.flush());
    match res {
        Ok(()) => Ok(0),
        Err(e) if is_broken_pipe_err(&e) => {
            debug_log::log_event("broken_pipe", &e.to_string(), None);
            Ok(0)
        }
        Err(e) => Err(e.to_string()),
    }
}

pub fn main_entry() {
    debug_log::install_panic_hook_once();
    let prog = invoked_prog_name();
    match run(prog) {
        Ok(0) => {}
        Ok(code) => std::process::exit(code),
        Err((_, err)) if is_broken_pipe_msg(&err) => {
            debug_log::log_event("broken_pipe", &err, None);
        }
        Err((code, err)) => {
            debug_log::log_event("cli_error", &err, None);
            eprintln!("{prog}: {err}");
            std::process::exit(code);
        }
    }
}

#[derive(Debug, Default, Clone)]
pub(crate) struct SearchOpts {
    positionals: Vec<String>,
    cwd: Option<PathBuf>,
    scope: Option<PathBuf>,
    extra_scopes: Vec<PathBuf>,
    is_files: bool,
    pure_find: bool,
    use_cwd: bool,
    exts: Vec<String>,
    kind: Option<&'static str>,
    globs: Vec<String>,
    not_globs: Vec<String>,
    name_is: Vec<String>,
    not_words: Vec<String>,
    exclude_path_words: Vec<String>,
    words_in_path: bool,
    prefix: Option<String>,
    suffix: Option<String>,
    size_min: Option<u64>,
    size_max: Option<u64>,
    mtime_min: Option<i64>,
    mtime_max: Option<i64>,
    since_secs: Option<u64>,
    hidden: bool,
    limit: Option<u64>,
    offset: Option<u64>,
    dmenu: bool,
    print0: bool,
    long: bool,
    json: bool,
    agent: bool,
    auto_agent: bool,
    toon: bool,
    include_artifacts: bool,
    no_wait: bool,
}

impl SearchOpts {
    pub(crate) fn push_scope(&mut self, dir: PathBuf) {
        if self.scope.as_ref() == Some(&dir) || self.extra_scopes.contains(&dir) {
            return;
        }
        if self.scope.is_none() {
            self.scope = Some(dir);
        } else {
            self.extra_scopes.push(dir);
        }
    }

    pub(crate) fn all_scopes(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Some(s) = &self.scope {
            out.push(s.clone());
        }
        for s in &self.extra_scopes {
            if !out.contains(s) {
                out.push(s.clone());
            }
        }
        out
    }
}

pub(crate) enum CommandMode {
    Help,
    Version,
    Doctor,
    GrepHelp,
    SetupHelp,
    RevertHelp,
    MapHelp,
    BlastHelp,
    PatchHelp,
    PackHelp,
    SliceHelp,
    Dedup(Vec<String>),
    SavingsHelp,
    ClaudeHookHelp,
    ClaudeHook(claude_hook::ClaudeHookOpts),
    ExecCompact(Vec<String>),
    TraceHelp,
    ImpactHelp,
    RunHelp,
    BriefHelp,
    RenameHelp,
    SubcmdUsage(&'static str),
    Setup(setup::SetupOpts),
    Revert(setup::RevertOpts),
    Map(skeleton_map::MapOpts),
    Blast(blast::BlastOpts),
    Patch(patch_check::PatchOpts),
    Pack(pack::PackOpts),
    Slice(slice::SliceOpts),
    Savings(savings::SavingsOpts),
    Trace(trace_diag::TraceOpts),
    Impact(impact::ImpactOpts),
    Run(run_compress::RunOpts),
    Brief(brief::BriefOpts),
    Rename(rename::RenameOpts),
    Grep(grep::GrepOpts),
    Find(SearchOpts),
    Sizes {
        paths: Vec<PathBuf>,
        json: bool,
        agent: bool,
        auto_agent: bool,
        toon: bool,
        /// `-b` / `--bytes`: exact integer byte counts (`du -sb`). Default in agent mode unless
        /// `-h` / `--human-readable` / `--si` was explicitly requested.
        bytes: bool,
        explicit_human_units: bool,
        explicit_summarize: bool,
        depth: Option<usize>,
        top: Option<usize>,
        explicit_paths: bool,
        no_wait: bool,
    },
    Recent(SearchOpts),
    Info {
        json: bool,
        agent: bool,
        toon: bool,
    },
    RootList {
        json: bool,
    },
    RootAdd {
        path: PathBuf,
        json: bool,
    },
    RootRemove {
        path: PathBuf,
        json: bool,
    },
    RootContent {
        action: &'static str,
        root: Option<PathBuf>,
        json: bool,
        no_wait: bool,
    },
    DebugMode {
        action: &'static str,
        json: bool,
    },
    DebugLog(debug_log::DebugLogOpts),
}

const HELP: &str = "\
{PROG} {VERSION} - instant file search (talks to hyperdrive-helper)

USAGE:
  {PROG} [FLAGS] <WORDS...> [DIR]    search names (default; bare words never collide; alias: hfind)
  hgrep [FLAGS] <PATTERN> [PATH]     drop-in content search symlink (= {PROG} --grep / -G / g <PAT>)
  {PROG} --grep [FLAGS] <PAT> [DIR]  search file contents (-G, or '{PROG} g <PAT>'; '{PROG} --grep -h')
  {PROG} --setup [--all|--agent SLUG|--rules]  register hyp, MCP, hooks & hgrep/hfind/hd
  {PROG} --revert [--all|--agent SLUG|--dry-run|--json]  revert --setup cleanly (also --setup --revert)
  {PROG} --recent [--since 5m] [DIR] files changed or deleted recently
  {PROG} --sizes [-b|-h|-s|-d N|--top K] [DIR...]  folder size, counts, and top subdirs
  {PROG} --savings [--receipt|--quota|--dollars|--model SLUG|--json|--reset]  Token-ROI & post-seat tier
  {PROG} --claude-hook               native <2ms Claude PreToolUse (Grep|Glob) -> TOON X-Ray hook
  {PROG} --status                    index root, coverage, entries (alias: --info)
  {PROG} --doctor                    diagnose socket/pipe and helper setup
  {PROG} --debug-mode on|off|status  persist diagnostic debug mode (HYP_DEBUG=0 overrides off)
  {PROG} --debug-log [--tail N|--clear|--json]  inspect or clear ~/.config/hyperdrive/debug.jsonl
  {PROG} --root [list|add DIR|rm DIR|content]  manage indexed roots & trigram index (alias: --roots)
  {PROG} --slice <SPEC>... [--budget]  batch slice path:a-b, path:line, path#Sym, #Sym
  {PROG} --patch|--blast|--rename|--run -- CMD|--brief|--trace|--impact|--map|--pack|--dedup

EXAMPLES:
  {PROG} invoice 2024                  names containing 'invoice' and '2024'
  {PROG} -e pdf report ~/Documents     PDFs named *report* under ~/Documents
  {PROG} -c -e rs -e toml config       .rs and .toml files under the current dir
  {PROG} src/main                      words may match parent folders too
  {PROG} -t d node_modules -l 5        first 5 folders named node_modules
  {PROG} -H zshrc                      include dotfiles
  {PROG} --size-min 1g -t f -L         big files, with size and age
  {PROG} recent --since 10m -c         what changed here in the last 10 minutes
  {PROG} g -e rs 'fn main'             .rs files under the current dir containing 'fn main'
  {PROG} -a -c parser                  compact JSON for LLM agents
  nvim \"$({PROG} --dmenu -e md | fzf)\" pipe into a picker

FILTERS:
  -e, --ext <EXT>          extension (repeatable: -e rs -e toml)
  -t, --type <f|d|l>       file, dir, or symlink
  -g, --glob <GLOB>        filename glob (repeatable, e.g. '*.config.*')
      --not-glob <GLOB>    exclude filename glob
      --name-is <NAME>     exact filename, case-folded
  -E, --exclude <WORD>     exclude path component or filename word
      --not-word <WORD>    exclude filename word only
  -p, --words-in-path      words may match parent folders (auto when a word has '/')
      --prefix <TEXT>      filename starts with TEXT
      --suffix <TEXT>      filename ends with TEXT
      --size-min <SIZE>    min size (512, 10k, 5m, 1g)
      --size-max <SIZE>    max size
      --since <T>          modified within T (60s, 10m, 2h, 7d)
  -H, --hidden             include dotfiles and dot folders

SCOPE AND PAGING:
  -c, --cwd                search only the current directory tree
  -d, --dir <DIR>          search only DIR (a trailing DIR argument works too)
  -l, -n, --limit <N>      max results (default 50, max 2000)
      --offset <N>         skip N results (paging)
      --recent             same as '{PROG} recent'

OUTPUT:
  (default)                one absolute path per line
  -L, --long               kind, size, age, path
      --dmenu              plain paths for Walker, Fuzzel, Rofi, fzf, Neovim
  -0, --print0             NUL-separated paths (xargs -0)
  -j, --json               full JSON
  -a, --agent              compact JSON for LLMs (skips target, dist, .venv, __pycache__)
      --toon               column-0 plain factored text (even on TTY; default in auto-agent)
      --classic            force classic 'path:line:text' output on hgrep / --grep (--grep-output)
      --include-artifacts  keep build folders in --agent mode
      --no-wait            do not wait for the first index build
      --human              plain text even when an AI agent runs {PROG}
      --help-full          this help (an AI agent gets a short card for -h)
  -h, --help               this help
  -V, --version            version

ENVIRONMENT:
  HYPERDRIVE_SOCK          helper socket (Unix) or \\\\.\\pipe\\... (Windows)
  HYPERDRIVE_HELPER        helper binary used for auto-start
  HYP_OUTPUT               output mode for '{PROG} g' / hgrep: auto (default), grep, or toon
  HYP_AGENT_FORMAT         auto-agent format: toon (default) or json
  HYP_FORCE_HUMAN=1        never switch to agent output (see below)

AI AGENTS:
  When stdout is not a terminal and an agent variable is set (CLAUDECODE, GEMINI_CLI,
  ANTIGRAVITY_AGENT, GROK_CLI, CODEX_SANDBOX, ...), g, sizes, recent and find answer in
  agent mode (-a) unless -j, -0, --dmenu, -L or --human is given.";

fn base_prog_name(prog: &str) -> &str {
    if matches!(prog, "hgrep" | "hfind") {
        "hyp"
    } else {
        prog
    }
}

fn help_text(prog: &str) -> String {
    HELP.replace("{PROG}", base_prog_name(prog))
        .replace("{VERSION}", env!("CARGO_PKG_VERSION"))
}

#[allow(dead_code)]
fn print_help(prog: &str) {
    let _ = write_stdout_line(&help_text(prog));
}

/// The 1-turn syntax card printed for `--help` when an AI agent runs the CLI (`--help-full`
/// prints the full text). At most 300 bytes.
const AGENT_HELP: &str = "\
{PROG} g 'A|B' [DIR..] [-.]  grep; a|b is regex, -. dotfiles
{PROG} g -w SYM -e rs DIR   whole word, .rs only
{PROG} g -c PAT DIR..       exact counts per dir
{PROG} sizes -b DIR..       exact bytes (batch: c1 + c2, not &&/|)
{PROG} QUERY [DIR]|slice f1#S f2:a-b|patch .. --verify CMD
--help-full";

pub(crate) fn agent_help(prog: &str) -> String {
    AGENT_HELP.replace("{PROG}", base_prog_name(prog))
}

/// Compact `<= 295` B syntax card printed for `help` / `-h` / `--help` in headless (MCP `hd`)
/// evaluation (`--help-full` still prints full help; CLI `AGENT_HELP` is unchanged).
const HEADLESS_HELP: &str = "\
{PROG} g 'A|B' [DIR] [-c|-l|-F|-N K|-.]; sizes [DIR]; slice f#Sym|f:a-b
{PROG} blast Sym; brief 'task'; impact; trace <f>; run -- CMD
{PROG} rename Old New --verify 'CMD'
{PROG} patch (f.. --old A --new B)+ --verify 'CMD'
chain '+'. rc=0 = written+verified. --help-full";

pub(crate) fn headless_help(prog: &str) -> String {
    HEADLESS_HELP.replace("{PROG}", base_prog_name(prog))
}

fn headless_subcmd_help(mode: &CommandMode) -> Option<&'static str> {
    let key = match mode {
        CommandMode::PatchHelp => "patch",
        CommandMode::RenameHelp => "rename",
        CommandMode::BriefHelp => "brief",
        CommandMode::SliceHelp => "slice",
        CommandMode::BlastHelp => "blast",
        CommandMode::PackHelp => "pack",
        CommandMode::TraceHelp => "trace",
        CommandMode::ImpactHelp => "impact",
        CommandMode::RunHelp => "run",
        CommandMode::MapHelp => "map",
        CommandMode::SavingsHelp => "savings",
        _ => return None,
    };
    subcmd_usage(key)
}

/// Environment variables set by AI coding agents (Claude Code, Antigravity, Gemini CLI, Grok,
/// Codex, Hermes, OpenCode, oh-my-pi, Cursor, Aider).
const AGENT_ENV_VARS: [&str; 16] = [
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "ANTIGRAVITY_AGENT",
    "ANTIGRAVITY_CLI",
    "GEMINI_CLI",
    "GROK_CLI",
    "GROK_AGENT",
    "GROK_SESSION_ID",
    "CODEX_SANDBOX",
    "CODEX_ENV",
    "HERMES_SESSION",
    "OPENCODE",
    "OMP_AGENT",
    "PI_AGENT",
    "CURSOR_AGENT",
    "AIDER",
];

/// Whether an AI agent runs the CLI: stdout is not a terminal, one of `AGENT_ENV_VARS` is set
/// (non-empty, not `0`), and `HYP_FORCE_HUMAN=1` is not set.
fn agent_env_from(stdout_is_tty: bool, var: impl Fn(&str) -> Option<String>) -> bool {
    if var("HYP_FORCE_HUMAN").is_some_and(|v| v == "1") {
        return false;
    }
    if var("ANTIGRAVITY_SOURCE_METADATA").is_some_and(|v| v.contains("\"toolCall\"")) {
        return true;
    }
    if stdout_is_tty {
        return false;
    }
    AGENT_ENV_VARS
        .iter()
        .any(|name| var(name).is_some_and(|v| !v.is_empty() && v != "0"))
}

pub(crate) fn is_agent_env() -> bool {
    agent_env_from(io::stdout().is_terminal(), |name| {
        env::var_os(name).map(|v| v.to_string_lossy().into_owned())
    })
}

/// Removes `--human` and turns `--help-full` into `--help` (both only before `--`).
/// Returns `(args, human, help_full)`.
pub(crate) fn take_output_flags(raw: &[String]) -> (Vec<String>, bool, bool) {
    let ddash = raw.iter().position(|a| a == "--").unwrap_or(raw.len());
    let mut human = false;
    let mut help_full = false;
    let mut args = Vec::with_capacity(raw.len());
    for (i, a) in raw.iter().enumerate() {
        if i < ddash && a == "--human" {
            human = true;
        } else if i < ddash && a == "--help-full" {
            help_full = true;
            args.push("--help".to_owned());
        } else {
            args.push(a.clone());
        }
    }
    (args, human, help_full)
}

/// Removes `--debug` before `--`, returning whether it was given.
pub(crate) fn take_debug_flag(args: &mut Vec<String>) -> bool {
    let ddash = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let mut found = false;
    let mut idx = 0;
    args.retain(|a| {
        let keep = !(idx < ddash && a == "--debug");
        if !keep {
            found = true;
        }
        idx += 1;
        keep
    });
    found
}

/// Removes `--toon` before `--`, returning whether it was given.
pub(crate) fn take_toon_flag(args: &mut Vec<String>) -> bool {
    let ddash = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let mut found = false;
    let mut idx = 0;
    args.retain(|a| {
        let keep = !(idx < ddash && a == "--toon");
        if !keep {
            found = true;
        }
        idx += 1;
        keep
    });
    found
}

/// Removes `--full` and `--dedup` before `--`, returning the active session dedup policy.
/// Keeps a leading `--dedup` mode flag intact when invoking `hyp --dedup [--status|--reset|--json]`.
pub(crate) fn take_dedup_flags(args: &mut Vec<String>) -> session_dedup::DedupPolicy {
    let keep_leading_mode = args.first().map(String::as_str) == Some("--dedup")
        && (args.len() == 1
            || args.get(1).is_some_and(|a| {
                matches!(
                    a.as_str(),
                    "--reset" | "--status" | "--json" | "-j" | "-h" | "--help" | "reset" | "status"
                )
            }));
    let ddash = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let mut policy = session_dedup::DedupPolicy::default();
    let mut idx = 0usize;
    args.retain(|a| {
        let is_mode_head = idx == 0 && keep_leading_mode;
        let strip = !is_mode_head && idx < ddash && matches!(a.as_str(), "--full" | "--dedup");
        if idx < ddash && !is_mode_head {
            if a == "--full" {
                policy.full = true;
            } else if a == "--dedup" {
                policy.explicit_dedup = true;
            }
        }
        idx += 1;
        !strip
    });
    policy
}

const AUTO_SLICE_BUDGET_TOKENS: usize = 2_000;
const AUTO_ESCALATE_TOKEN_BUDGET: u64 = 600;
const AUTO_ESCALATE_MAX_FILES: u64 = 10;

const DECL_LEAD_KEYWORDS: [&str; 16] = [
    "pub",
    "fn",
    "trait",
    "struct",
    "enum",
    "impl",
    "const",
    "static",
    "def",
    "class",
    "interface",
    "func",
    "function",
    "export",
    "async",
    "type",
];

fn has_find_only_filters(opts: &SearchOpts) -> bool {
    opts.kind.is_some()
        || !opts.globs.is_empty()
        || !opts.not_globs.is_empty()
        || !opts.name_is.is_empty()
        || !opts.not_words.is_empty()
        || !opts.exclude_path_words.is_empty()
        || opts.words_in_path
        || opts.prefix.is_some()
        || opts.suffix.is_some()
        || opts.size_min.is_some()
        || opts.size_max.is_some()
        || opts.mtime_min.is_some()
        || opts.mtime_max.is_some()
        || opts.since_secs.is_some()
        || opts.offset.is_some()
}

fn looks_like_dotted_filename(token: &str) -> bool {
    token.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty()
            && (1..=6).contains(&ext.len())
            && ext.bytes().all(|b| b.is_ascii_alphabetic())
    })
}

fn is_code_ident_piece(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 3 || b.len() > 128 {
        return false;
    }
    if !(b[0].is_ascii_alphabetic() || b[0] == b'_') {
        return false;
    }
    if !b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_') {
        return false;
    }
    let has_underscore = b.contains(&b'_');
    let has_lower = b.iter().any(u8::is_ascii_lowercase);
    let has_upper = b.iter().any(u8::is_ascii_uppercase);
    let is_screaming_caps = has_upper && !has_lower && b.len() >= 4;
    let is_camel_case = has_lower
        && has_upper
        && (b[0].is_ascii_lowercase() || b[1..].iter().any(u8::is_ascii_uppercase));
    has_underscore || is_camel_case || is_screaming_caps
}

/// True when a bare single token looks unmistakably like a code symbol or bounded qualified/
/// alternated symbol query rather than a filename, path, glob, regex, or plain prose word.
fn looks_like_code_symbol(raw: &str) -> bool {
    let t = raw.trim();
    if t.len() < 3 || t.len() > 160 || t.contains(['/', '\\', '*', '?', '.', ' ', '\t', '\n', '\r'])
    {
        return false;
    }
    if t.contains('|') {
        let parts: Vec<&str> = t.split('|').collect();
        return (2..=4).contains(&parts.len()) && parts.iter().all(|p| looks_like_code_symbol(p));
    }
    if t.contains("::") {
        let parts: Vec<&str> = t.split("::").collect();
        return (2..=4).contains(&parts.len())
            && parts.iter().all(|p| {
                !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
            && parts.iter().any(|p| p.len() >= 3);
    }
    if let Some((lhs, rhs)) = t.split_once("->") {
        return !rhs.contains("->")
            && !lhs.is_empty()
            && !rhs.is_empty()
            && lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && rhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    is_code_ident_piece(t)
}

fn build_grep_opts_from_find(
    opts: &SearchOpts,
    pattern: String,
    fallback_cwd: &Path,
    bounded_escalation: bool,
) -> grep::GrepOpts {
    let all_scopes = opts.all_scopes();
    let (scopes, explicit_scopes) = if !all_scopes.is_empty() {
        (all_scopes, true)
    } else {
        let dir = opts
            .cwd
            .clone()
            .or_else(|| canonical_dir_at(fallback_cwd, ".").ok())
            .unwrap_or_else(|| fallback_cwd.to_path_buf());
        (vec![dir], false)
    };
    let mut mode = "literal";
    let mut explicit_mode = false;
    let mut branch_sources = Vec::new();
    let mut auto_regex_literals = Vec::new();
    if bounded_escalation {
        if pattern.contains('|') {
            mode = "regex";
            branch_sources = pattern.split('|').map(str::to_owned).collect();
            auto_regex_literals = branch_sources.clone();
        } else if is_code_ident_piece(&pattern) {
            mode = "symbol";
            explicit_mode = true;
        }
    }
    grep::GrepOpts {
        pattern: Some(pattern),
        mode,
        case: "smart",
        output: grep::Output::Matches,
        scopes,
        exts: opts.exts.clone(),
        hidden: opts.hidden,
        include_artifacts: opts.include_artifacts,
        agent: true,
        auto_agent: true,
        toon: opts.toon,
        json: false,
        explicit_scopes,
        no_wait: opts.no_wait,
        token_budget: bounded_escalation.then_some(AUTO_ESCALATE_TOKEN_BUDGET),
        explicit_mode,
        auto_regex_literals,
        branch_sources,
        limit: if bounded_escalation {
            Some(opts.limit.unwrap_or(AUTO_ESCALATE_MAX_FILES).min(25))
        } else {
            opts.limit
        },
        per_file: bounded_escalation.then_some(3),
        ..grep::GrepOpts::default()
    }
}

/// Routes bare auto-agent declaration queries (`pub trait Foo`, `fn bar`, `struct Baz`, ...)
/// directly to `CommandMode::Grep` before filename `Find` runs.
fn try_decl_grep_from_find(opts: &SearchOpts, cwd: &Path) -> Option<grep::GrepOpts> {
    if opts.is_files || opts.pure_find || has_find_only_filters(opts) || opts.positionals.len() < 2
    {
        return None;
    }
    let head = opts.positionals[0].as_str();
    if !DECL_LEAD_KEYWORDS.contains(&head) {
        return None;
    }
    if opts.positionals[1..]
        .iter()
        .any(|t| t.contains(['/', '\\', '*']) || looks_like_dotted_filename(t))
    {
        return None;
    }
    let pattern = opts.positionals.join(" ");
    Some(build_grep_opts_from_find(opts, pattern, cwd, false))
}

/// Converts a bare auto-agent `hyp <EXISTING_FILE[:L|#Sym]>` find invocation into
/// `CommandMode::Slice` when no find filter flags are set and the single positional contains
/// a path separator (`/`, `\`), leading dotfile (`.env.production`), or slice anchor
/// (`#Sym`, `:line`) resolving to an existing regular file on disk. Bare non-dot filenames
/// without `/` (e.g. `hyp Cargo.toml`) stay `Find`.
fn try_auto_slice_from_find(opts: &SearchOpts, cwd: &Path) -> Option<slice::SliceOpts> {
    let scope_dir = canonical_dir_at(cwd, ".").ok()?;
    try_auto_slice_from_find_in(opts, &scope_dir)
}

fn try_auto_slice_from_find_in(opts: &SearchOpts, scope_dir: &Path) -> Option<slice::SliceOpts> {
    if opts.is_files
        || opts.pure_find
        || opts.positionals.len() != 1
        || opts.scope.is_some()
        || !opts.extra_scopes.is_empty()
        || opts.use_cwd
        || !opts.exts.is_empty()
        || has_find_only_filters(opts)
        || opts.limit.is_some()
    {
        return None;
    }
    let raw = opts.positionals[0].as_str();
    if raw.is_empty() {
        return None;
    }
    let spec = slice::parse_spec(raw, scope_dir).ok()?;
    let file_part = match &spec {
        slice::SliceSpec::FileWhole { path, .. } => {
            let is_dotfile = path.starts_with('.') && path.len() > 1 && path != "..";
            if !path.contains(['/', '\\']) && !is_dotfile {
                return None;
            }
            path.as_str()
        }
        slice::SliceSpec::FileSymbol { path, .. }
        | slice::SliceSpec::FileRange { path, .. }
        | slice::SliceSpec::FileLine { path, .. } => path.as_str(),
        slice::SliceSpec::BareSymbol { .. } => return None,
    };
    if opts.hidden && !path_contains_dot_component(Path::new(file_part)) {
        return None;
    }
    let candidate = {
        let p = Path::new(file_part);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            scope_dir.join(p)
        }
    };
    if !fs::metadata(&candidate).is_ok_and(|m| m.is_file()) {
        return None;
    }
    Some(slice::SliceOpts {
        raw_specs: vec![raw.to_owned()],
        budget_tokens: AUTO_SLICE_BUDGET_TOKENS,
        line_context: slice::DEFAULT_LINE_CONTEXT,
        scope_dir: scope_dir.to_path_buf(),
        sig_only: false,
        line_numbers: false,
        json: false,
        agent: true,
        auto_agent: true,
        toon: opts.toon,
        include_artifacts: opts.include_artifacts,
        include_secrets: false,
        no_wait: opts.no_wait,
    })
}

/// Auto agent mode: an AI agent that omits `-a` still gets the compact, token-budgeted reply
/// from `g`, `sizes`, `recent` and find. Explicit output formats are kept as asked: `-j`,
/// `--pipe`, `--vimgrep`, `-0`, `-l`, `-L`, `-o`, `-h`, `-q` for `g`; `--dmenu` and `--long`
/// for find and recent.
#[cfg(test)]
pub(crate) fn apply_auto_agent(mode: &mut CommandMode) {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    apply_auto_agent_at(mode, &cwd);
}

pub(crate) fn apply_auto_agent_at(mode: &mut CommandMode, cwd: &Path) {
    match mode {
        CommandMode::Grep(o)
            if !o.agent
                && !o.json
                && !o.pipe
                && !o.vimgrep
                && !o.print0
                && !o.quiet
                && !o.only_matching
                && !o.no_filename
                && o.output != grep::Output::Files =>
        {
            o.agent = true;
            o.auto_agent = true;
        }
        CommandMode::Sizes {
            json,
            agent,
            auto_agent,
            bytes,
            explicit_human_units,
            ..
        } if !*json => {
            if !*agent {
                *agent = true;
                *auto_agent = true;
            }
            if !*explicit_human_units {
                *bytes = true;
            }
        }
        CommandMode::Find(opts) if !opts.json && !opts.print0 && !opts.dmenu && !opts.long => {
            if let Some(slice_opts) = try_auto_slice_from_find(opts, cwd) {
                *mode = CommandMode::Slice(slice_opts);
            } else if let Some(grep_opts) = try_decl_grep_from_find(opts, cwd) {
                *mode = CommandMode::Grep(grep_opts);
            } else {
                opts.agent = true;
                opts.auto_agent = true;
                opts.json = true;
            }
        }
        CommandMode::Recent(opts) if !opts.json && !opts.print0 && !opts.dmenu && !opts.long => {
            opts.agent = true;
            opts.auto_agent = true;
            opts.json = true;
        }
        CommandMode::Map(opts) if !opts.json => {
            opts.exact_bytes = true;
        }
        CommandMode::Blast(opts) if !opts.json => {
            opts.agent = true;
            opts.auto_agent = true;
        }
        CommandMode::Patch(opts) if !opts.agent && !opts.json => {
            opts.agent = true;
            opts.auto_agent = true;
        }
        CommandMode::Pack(opts) if !opts.json && !opts.agent => {
            opts.agent = true;
            opts.auto_agent = true;
        }
        CommandMode::Slice(opts) if !opts.json && !opts.agent => {
            opts.agent = true;
            opts.auto_agent = true;
        }
        CommandMode::Trace(opts) if !opts.json && !opts.agent => {
            opts.agent = true;
            opts.auto_agent = true;
        }
        CommandMode::Impact(opts) if !opts.json && !opts.agent => {
            opts.agent = true;
            opts.auto_agent = true;
        }
        CommandMode::Run(opts) if !opts.json && !opts.agent => {
            opts.agent = true;
            opts.auto_agent = true;
        }
        CommandMode::Brief(opts) if !opts.json && !opts.agent => {
            opts.agent = true;
            opts.auto_agent = true;
        }
        CommandMode::Rename(opts) if !opts.json && !opts.agent => {
            opts.agent = true;
            opts.auto_agent = true;
        }
        _ => {}
    }
}

/// Applies `HYP_OUTPUT=auto|grep|toon` to `hyp g` / `hgrep` when neither `--grep`, `--toon`,
/// `-a`, nor `-j` (nor another explicit grep format flag) was given on the CLI.
pub(crate) fn apply_hyp_output_pref(
    mode: &mut CommandMode,
    explicit_toon: bool,
    human: bool,
    in_agent_env: bool,
    hyp_output: Option<toon_sigil::HypOutputPref>,
) {
    let CommandMode::Grep(o) = mode else {
        return;
    };
    if o.force_grep_output
        || explicit_toon
        || o.toon
        || o.explicit_agent
        || o.json
        || human
        || o.pipe
        || o.vimgrep
        || o.print0
        || o.quiet
        || o.only_matching
        || o.no_filename
        || o.output == grep::Output::Files
    {
        return;
    }
    match hyp_output {
        Some(toon_sigil::HypOutputPref::Grep) => {
            o.pipe = true;
            o.force_grep_output = true;
            o.agent = false;
            o.auto_agent = false;
            o.toon = false;
        }
        Some(toon_sigil::HypOutputPref::Toon) => {
            o.agent = true;
            o.auto_agent = in_agent_env;
            o.toon = true;
        }
        Some(toon_sigil::HypOutputPref::Auto) | None => {}
    }
}

/// Applies Column-0 Plain Factored Text (`toon_sigil`) selection to agent commands:
/// `--toon` enables it explicitly, `auto_agent` or agent-env `-a` enables it by default unless
/// `HYP_AGENT_FORMAT=json`, while non-agent `-a` stays JSON unless `HYP_AGENT_FORMAT=toon`.
pub(crate) fn apply_toon_format(
    mode: &mut CommandMode,
    explicit_toon: bool,
    human: bool,
    in_agent_env: bool,
    env_fmt: Option<toon_sigil::AgentFormat>,
) {
    match mode {
        CommandMode::Grep(o) => {
            if o.json || human || (o.force_grep_output && !explicit_toon) {
                o.toon = false;
            } else if explicit_toon || o.toon {
                o.agent = true;
                o.toon = true;
            } else {
                o.toon =
                    toon_sigil::resolve_toon(false, o.auto_agent, o.agent, in_agent_env, env_fmt);
            }
        }
        CommandMode::Sizes {
            json,
            agent,
            auto_agent,
            toon,
            bytes,
            explicit_human_units,
            ..
        } => {
            if *json || human {
                *toon = false;
            } else if explicit_toon || *toon {
                *agent = true;
                *toon = true;
                if !*explicit_human_units {
                    *bytes = true;
                }
            } else {
                *toon = toon_sigil::resolve_toon(false, *auto_agent, *agent, in_agent_env, env_fmt);
            }
        }
        CommandMode::Find(opts) | CommandMode::Recent(opts) => {
            if (opts.json && !opts.agent) || human {
                opts.toon = false;
            } else if explicit_toon || opts.toon {
                opts.agent = true;
                opts.json = true;
                opts.toon = true;
            } else {
                opts.toon = toon_sigil::resolve_toon(
                    false,
                    opts.auto_agent,
                    opts.agent,
                    in_agent_env,
                    env_fmt,
                );
            }
        }
        CommandMode::Info { json, agent, toon } => {
            if *json || human {
                *toon = false;
            } else if explicit_toon || *toon {
                *agent = true;
                *toon = true;
            } else {
                *toon = toon_sigil::resolve_toon(false, false, *agent, in_agent_env, env_fmt);
            }
        }
        CommandMode::Map(opts) => {
            if opts.json || (human && !opts.explicit_bytes) {
                opts.exact_bytes = false;
            } else if explicit_toon {
                opts.exact_bytes = true;
            }
        }
        CommandMode::Patch(opts) => {
            if opts.json || human {
                opts.toon = false;
            } else if explicit_toon || opts.toon {
                opts.agent = true;
                opts.toon = true;
            } else {
                opts.toon = toon_sigil::resolve_toon(
                    false,
                    opts.auto_agent,
                    opts.agent,
                    in_agent_env,
                    env_fmt,
                );
            }
        }
        CommandMode::Blast(opts) => {
            if opts.json || human {
                opts.toon = false;
            } else if explicit_toon || opts.toon {
                opts.agent = true;
                opts.toon = true;
            } else {
                opts.toon = toon_sigil::resolve_toon(
                    false,
                    opts.auto_agent,
                    opts.agent,
                    in_agent_env,
                    env_fmt,
                );
            }
        }
        CommandMode::Pack(o) => {
            if o.json {
                o.toon = false;
            } else if explicit_toon {
                o.agent = true;
                o.toon = true;
            } else if human {
                o.toon = true;
            } else {
                o.toon = env_fmt != Some(toon_sigil::AgentFormat::Json);
            }
        }
        CommandMode::Slice(opts) => {
            if opts.json || human {
                opts.toon = false;
            } else if explicit_toon || opts.toon {
                opts.agent = true;
                opts.toon = true;
            } else {
                opts.toon = toon_sigil::resolve_toon(
                    false,
                    opts.auto_agent,
                    opts.agent,
                    in_agent_env,
                    env_fmt,
                );
            }
        }
        CommandMode::Trace(opts) => {
            if opts.json || human {
                opts.toon = false;
            } else if explicit_toon || opts.toon {
                opts.agent = true;
                opts.toon = true;
            } else {
                opts.toon = toon_sigil::resolve_toon(
                    false,
                    opts.auto_agent,
                    opts.agent,
                    in_agent_env,
                    env_fmt,
                );
            }
        }
        CommandMode::Impact(opts) => {
            if opts.json || human {
                opts.toon = false;
            } else if explicit_toon || opts.toon {
                opts.agent = true;
                opts.toon = true;
            } else {
                opts.toon = toon_sigil::resolve_toon(
                    false,
                    opts.auto_agent,
                    opts.agent,
                    in_agent_env,
                    env_fmt,
                );
            }
        }
        CommandMode::Run(opts) => {
            if opts.json || human {
                opts.toon = false;
            } else if explicit_toon || opts.toon {
                opts.agent = true;
                opts.toon = true;
            } else {
                opts.toon = toon_sigil::resolve_toon(
                    false,
                    opts.auto_agent,
                    opts.agent,
                    in_agent_env,
                    env_fmt,
                );
            }
        }
        CommandMode::Rename(opts) => {
            if opts.json || human {
                opts.toon = false;
            } else if explicit_toon || opts.toon {
                opts.agent = true;
                opts.toon = true;
            } else {
                opts.toon = toon_sigil::resolve_toon(
                    false,
                    opts.auto_agent,
                    opts.agent,
                    in_agent_env,
                    env_fmt,
                );
            }
        }
        CommandMode::Brief(o) => {
            if o.json {
                o.toon = false;
            } else if explicit_toon {
                o.agent = true;
                o.toon = true;
            } else if human {
                o.toon = true;
            } else {
                o.toon = env_fmt != Some(toon_sigil::AgentFormat::Json);
            }
        }
        _ => {}
    }
}

fn parse_kind(raw: &str) -> Result<&'static str, String> {
    match raw {
        "f" | "file" => Ok("file"),
        "d" | "dir" | "directory" | "folder" => Ok("dir"),
        "l" | "link" | "symlink" => Ok("link"),
        _ => Err(format!("invalid --type '{raw}' (expected f, d, or l)")),
    }
}

fn parse_ext(raw: &str) -> Result<String, String> {
    let clean = raw.trim_start_matches('.');
    if clean.is_empty() || !clean.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(format!("invalid extension: '{raw}' (use e.g. -e rs)"));
    }
    Ok(clean.to_owned())
}

fn parse_limit(raw: &str) -> Result<u64, String> {
    let n: u64 = raw
        .parse()
        .map_err(|_| format!("invalid limit: '{raw}' (use a number, e.g. -l 20)"))?;
    if n == 0 {
        return Err("limit must be >= 1".into());
    }
    Ok(n.min(MAX_LIMIT))
}

const WORKSPACE_SUBDIR_PARENTS: [&str; 5] = ["crates", "apps", "packages", "libs", "services"];

fn is_workspace_root_candidate(dir: &Path) -> bool {
    if dir.join(".git").exists() {
        return true;
    }
    let has_manifest = dir.join("Cargo.toml").is_file()
        || dir.join("pnpm-workspace.yaml").is_file()
        || dir.join("package.json").is_file();
    has_manifest
        && WORKSPACE_SUBDIR_PARENTS
            .iter()
            .any(|p| dir.join(p).is_dir())
}

/// Probes `<base>/{crates,apps,packages,libs,services}/<raw>` across `cwd` and its nearest
/// workspace-root ancestor when `<cwd>/<raw>` does not exist directly.
/// Returns `Ok(Some(dir))` iff uniquely 1 canonical directory matches, `Ok(None)` when 0 match,
/// and `Err(...)` when `>= 2` directories match ambiguously.
pub(crate) fn resolve_workspace_subdir_checked_at(
    cwd: &Path,
    raw: &str,
) -> Result<Option<PathBuf>, String> {
    if raw.is_empty()
        || raw.starts_with('~')
        || raw.contains(['*', '?', '[', '{', '\0'])
        || Path::new(raw).is_absolute()
        || resolve_at(cwd, raw).exists()
    {
        return Ok(None);
    }
    let mut clean_rel = PathBuf::new();
    let mut has_normal = false;
    for comp in Path::new(raw).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                has_normal = true;
                clean_rel.push(seg);
            }
            _ => return Ok(None),
        }
    }
    if !has_normal {
        return Ok(None);
    }

    let canon_cwd = fs::canonicalize(cwd)
        .map(client::strip_verbatim_prefix)
        .unwrap_or_else(|_| cwd.to_path_buf());
    let mut bases = vec![canon_cwd.clone()];
    for anc in canon_cwd.ancestors().skip(1).take(8) {
        if is_workspace_root_candidate(anc) {
            bases.push(anc.to_path_buf());
            break;
        }
    }

    let mut hits: Vec<PathBuf> = Vec::new();
    for base in &bases {
        for parent in WORKSPACE_SUBDIR_PARENTS {
            let cand = base.join(parent).join(&clean_rel);
            if let Ok(canon) = fs::canonicalize(&cand)
                && canon.is_dir()
            {
                let clean = client::strip_verbatim_prefix(canon);
                if !hits.contains(&clean) {
                    hits.push(clean);
                }
            }
        }
    }
    match hits.len() {
        0 => Ok(None),
        1 => Ok(hits.into_iter().next()),
        _ => {
            let list = hits
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            Err(format!("ambiguous workspace path '{raw}': matches {list}"))
        }
    }
}

pub(crate) fn resolve_workspace_subdir_at(cwd: &Path, raw: &str) -> Option<PathBuf> {
    resolve_workspace_subdir_checked_at(cwd, raw).ok().flatten()
}

pub(crate) fn scope_exists_at(cwd: &Path, raw: &str) -> bool {
    resolve_at(cwd, raw).exists() || resolve_workspace_subdir_at(cwd, raw).is_some()
}

pub(crate) fn resolve_at(cwd: &Path, raw: &str) -> PathBuf {
    let path = Path::new(raw);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

pub(crate) fn canonical_path_at(cwd: &Path, raw: &str) -> Result<PathBuf, String> {
    let path = resolve_at(cwd, raw);
    if !path.exists()
        && let Some(ws_dir) = resolve_workspace_subdir_checked_at(cwd, raw)?
    {
        return Ok(ws_dir);
    }
    let resolved = client::strip_verbatim_prefix(
        fs::canonicalize(&path)
            .map_err(|e| format!("cannot resolve path '{}': {e}", path.display()))?,
    );
    Ok(resolved)
}

pub(crate) fn canonical_dir_at(cwd: &Path, raw: &str) -> Result<PathBuf, String> {
    let path = resolve_at(cwd, raw);
    if !path.exists()
        && let Some(ws_dir) = resolve_workspace_subdir_checked_at(cwd, raw)?
    {
        return Ok(ws_dir);
    }
    let resolved = client::strip_verbatim_prefix(
        fs::canonicalize(&path)
            .map_err(|e| format!("cannot resolve path '{}': {e}", path.display()))?,
    );
    if !resolved.is_dir() {
        return Err(format!("'{}' is not a directory", resolved.display()));
    }
    Ok(resolved)
}

#[allow(dead_code)]
pub(crate) fn canonical_dir(raw: &str) -> Result<PathBuf, String> {
    canonical_dir_at(Path::new("."), raw)
}

/// Compact 2-line syntax + example returned ONLY on 0-arg or invalid-arg subcommand errors
/// (`<= 45` tokens; 0 bytes added to valid calls).
pub(crate) fn subcmd_usage(subcmd: &str) -> Option<&'static str> {
    Some(match subcmd {
        "patch" => {
            "usage: hyp patch (<F..> --old A --new B)+ [--append T]|F a-b --content C|--spec J [--verify C] [--rollback-on-fail]\nex: hyp patch --spec '[{\"path\":\"a.py\",\"old\":\"x\",\"new\":\"y\"}]' --verify ct"
        }
        "slice" => {
            "usage: hyp slice <PATH:L1-L2|PATH:L|PATH#Sym|#Sym>... [-b TOK] [--sig] [-d DIR]\nex: hyp slice src/lib.rs#parse_args src/foo.rs:10-40 -b 1200"
        }
        "blast" => {
            "usage: hyp blast <SYMBOL> [DIR] [--depth 1|2] [-e EXT] [-b TOK]\nex: hyp blast compute_score src/ --depth 2"
        }
        "pack" => {
            "usage: hyp pack <TASK_WORDS...> [DIR] [-b TOK] [-n MAX_FILES]\nex: hyp pack \"token budget ceiling\" src/ -b 2000"
        }
        "trace" | "diag" => {
            "usage: hyp trace <LOG_FILE|LOG_TEXT|-> [-d DIR] [-b TOK] [-n FRAMES]\nex: hyp trace build.log -d . -b 900"
        }
        "impact" | "diff-blast" => {
            "usage: hyp impact|diff-blast [GIT_REV] [DIR] [--staged] [-e EXT] [-b TOK]\nex: hyp impact HEAD~1 . --budget 1200"
        }
        "brief" | "context" => {
            "usage: hyp brief <TASK_WORDS...> [DIR] [-b TOK]\nex: hyp brief \"quorum_min adapter guard\" src/ -b 2500"
        }
        "rename" => {
            "usage: hyp rename <OLD_SYM> <NEW_SYM> [-d DIR] [-n] [--verify \"<CMD>\"] [--rollback-on-fail]\nex: hyp rename old_fn new_fn -d src/ --verify \"cargo test\" --rollback-on-fail"
        }
        "run" => {
            "usage: hyp run [-d DIR] [-b TOK] [--timeout SEC] -- <CMD> [ARGS...]\nex: hyp run -- cargo test --release"
        }
        "sizes" | "du" => {
            "usage: hyp sizes [DIR...] [-b|-h|-s] [-d DEPTH] [--top K]\nex: hyp sizes src/ -d 2 --top 10"
        }
        "map" => {
            "usage: hyp map [DIR] [-d DEPTH] [-n MAX_ENTRIES] [-b]\nex: hyp map src/ -d 3 -n 40"
        }
        "grep" | "g" => {
            "usage: hyp g <PATTERN> [PATH...] [-c|-l|-i|-w|-F|-.] [-e EXT] [-g GLOB] [-C N]\nex: hyp g \"fn parse\" src/ -e rs"
        }
        "files" => {
            "usage: hyp files [QUERY...] [DIR...] [-e EXT] [-g GLOB] [-t f|d|l] [-n LIMIT] [-.]\nex: hyp files -e rs crates apps"
        }
        "savings" => {
            "usage: hyp savings [--receipt|--quota|--dollars|--model SLUG|--json|--reset]\nex: hyp --savings --receipt --model sonnet-5.5"
        }
        _ => return None,
    })
}

pub(crate) fn with_subcmd_usage(subcmd: &str, err: String) -> String {
    if err.contains("\nusage: ") {
        return err;
    }
    match subcmd_usage(subcmd) {
        Some(hint) => format!("{err}\n{hint}"),
        None => err,
    }
}

fn is_unmistakable_grep_flag(arg: &str) -> bool {
    matches!(
        arg,
        "-i" | "--ignore-case"
            | "-F"
            | "--fixed-strings"
            | "-w"
            | "--word-regexp"
            | "--regex"
            | "--extended-regexp"
    ) || (arg.starts_with('-')
        && !arg.starts_with("--")
        && arg.len() > 2
        && arg[1..].chars().any(|ch| matches!(ch, 'i' | 'F' | 'w'))
        && arg[1..].chars().all(|ch| {
            matches!(
                ch,
                'i' | 'F' | 'w' | 'c' | 'E' | '.' | 'r' | 'R' | 'n' | 'H' | 'S' | 's' | 'v' | 'l'
            )
        }))
}

fn is_find_only_flag(arg: &str) -> bool {
    matches!(
        arg,
        "-t" | "--type"
            | "--size-min"
            | "--size-max"
            | "--dmenu"
            | "--name-is"
            | "--exact"
            | "--prefix"
            | "--suffix"
            | "--mtime-min"
            | "--mtime-max"
            | "--not-word"
            | "-p"
            | "--words-in-path"
    ) || (arg.starts_with("-t") && arg.len() > 2)
        || arg.starts_with("--type=")
        || arg.starts_with("--size-min=")
        || arg.starts_with("--size-max=")
        || arg.starts_with("--name-is=")
        || arg.starts_with("--prefix=")
        || arg.starts_with("--suffix=")
}

fn has_unmistakable_grep_flags(prefix: &[String]) -> bool {
    prefix.iter().any(|a| is_unmistakable_grep_flag(a))
        && !prefix.iter().any(|a| is_find_only_flag(a))
}

fn is_strict_find_only_flag(arg: &str) -> bool {
    matches!(
        arg,
        "--size-min"
            | "--size-max"
            | "--dmenu"
            | "--exact"
            | "--prefix"
            | "--suffix"
            | "--mtime-min"
            | "--mtime-max"
            | "--not-word"
            | "-p"
            | "--words-in-path"
    ) || arg.starts_with("--size-min=")
        || arg.starts_with("--size-max=")
        || arg.starts_with("--prefix=")
        || arg.starts_with("--suffix=")
        || arg.starts_with("--mtime-min=")
        || arg.starts_with("--mtime-max=")
        || arg.starts_with("--not-word=")
}

fn has_strict_find_only_flags_or_find_type(tail: &[String]) -> bool {
    let mut i = 0;
    while i < tail.len() {
        let a = tail[i].as_str();
        if a == "--" {
            break;
        }
        if is_strict_find_only_flag(a) {
            return true;
        }
        if matches!(a, "-t" | "--type") {
            if tail
                .get(i + 1)
                .is_some_and(|v| matches!(v.as_str(), "f" | "d" | "l" | "file" | "dir" | "link"))
            {
                return true;
            }
            i += 2;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-t").or_else(|| a.strip_prefix("--type="))
            && matches!(rest, "f" | "d" | "l" | "file" | "dir" | "link")
        {
            return true;
        }
        i += 1;
    }
    false
}

fn has_find_flags_for_subcmd(tail: &[String], allow_ext: bool) -> bool {
    for a in tail {
        if a == "--" {
            break;
        }
        if is_find_only_flag(a) {
            return true;
        }
        if !allow_ext
            && (matches!(a.as_str(), "-e" | "--ext" | "--extension")
                || (a.starts_with("-e") && a.len() > 2)
                || a.starts_with("--ext="))
        {
            return true;
        }
    }
    false
}

fn is_bare_setup_tail(tail: &[String]) -> bool {
    if tail.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < tail.len() {
        match tail[i].as_str() {
            "-h" | "--help" | "--agents" | "--all" | "--content-index" | "--dry-run" | "--json"
            | "--mcp-unified" | "--unified" | "--no-exec" | "--slim-tools" | "--eager-mcp"
            | "--rules" | "--claude-hook" | "--print-rules" | "--revert" | "--uninstall" => {}
            "--agent" => {
                i += 1;
                if tail
                    .get(i)
                    .is_none_or(|v| v.is_empty() || v.starts_with('-'))
                {
                    return false;
                }
            }
            s if s.starts_with("--agent=") && s.len() > "--agent=".len() => {}
            _ => return false,
        }
        i += 1;
    }
    true
}

fn is_bare_status_tail(tail: &[String]) -> bool {
    !tail.is_empty()
        && tail.iter().all(|a| {
            matches!(
                a.as_str(),
                "-j" | "--json" | "-a" | "--agent" | "-h" | "--help"
            )
        })
}

fn is_bare_root_tail(tail: &[String]) -> bool {
    if tail.is_empty() || has_find_flags_for_subcmd(tail, false) {
        return false;
    }
    if tail.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return true;
    }
    let first_pos = tail
        .iter()
        .find(|a| !matches!(a.as_str(), "-j" | "--json" | "-a" | "--agent" | "--no-wait"));
    first_pos.is_some_and(|v| {
        matches!(
            v.as_str(),
            "list" | "ls" | "add" | "rm" | "remove" | "content"
        )
    })
}

fn is_bare_recent_tail(tail: &[String]) -> bool {
    if tail.is_empty() {
        return false;
    }
    let first = tail[0].as_str();
    first.starts_with("--since")
        || first.starts_with("--changed-within")
        || matches!(
            first,
            "-." | "-H" | "--hidden" | "-a" | "--agent" | "-j" | "--json" | "-h" | "--help"
        )
}

fn is_bare_sizes_tail(tail: &[String], cwd: &Path) -> bool {
    if tail.is_empty() || has_find_flags_for_subcmd(tail, false) {
        return false;
    }
    let mut i = 0;
    while i < tail.len() {
        let a = tail[i].as_str();
        if matches!(a, "-d" | "--depth" | "--max-depth" | "--top") {
            if tail.get(i + 1).is_none() {
                return true;
            }
            i += 2;
            continue;
        }
        if is_sizes_flag(a)
            || matches!(a, "-c" | "-h" | "--help")
            || (a.starts_with("-d") && a.len() > 2 && a[2..].bytes().all(|b| b.is_ascii_digit()))
            || (a.starts_with("--") && !is_strict_find_only_flag(a))
            || scope_exists_at(cwd, a)
            || a.contains(['/', '\\'])
        {
            i += 1;
            continue;
        }
        return false;
    }
    true
}

fn is_bare_savings_tail(tail: &[String]) -> bool {
    if tail.is_empty() || has_find_flags_for_subcmd(tail, false) {
        return false;
    }
    let mut i = 0;
    while i < tail.len() {
        let a = tail[i].as_str();
        if matches!(a, "--model" | "-m") {
            if tail.get(i + 1).is_none() {
                return true;
            }
            i += 2;
            continue;
        }
        if a.starts_with("--") || matches!(a, "-j" | "-a" | "-h") {
            i += 1;
            continue;
        }
        return false;
    }
    true
}

fn is_bare_run_tail(tail: &[String]) -> bool {
    if tail.is_empty() {
        return false;
    }
    if tail.iter().any(|a| a == "--") {
        return true;
    }
    !has_find_flags_for_subcmd(tail, false) && tail.iter().all(|a| a.starts_with('-'))
}

fn looks_like_patch_range_token(tok: &str) -> bool {
    let base = tok.split('@').next().unwrap_or(tok);
    let Some((lhs, rhs)) = base.split_once('-') else {
        return false;
    };
    let l = lhs.strip_prefix('L').unwrap_or(lhs);
    let r = rhs.strip_prefix('L').unwrap_or(rhs);
    !l.is_empty()
        && !r.is_empty()
        && l.bytes().all(|b| b.is_ascii_digit())
        && r.bytes().all(|b| b.is_ascii_digit())
}

fn is_bare_patch_tail(tail: &[String]) -> bool {
    if tail.is_empty() || has_find_flags_for_subcmd(tail, false) {
        return false;
    }
    if tail.iter().all(|a| a.starts_with('-')) {
        return true;
    }
    if tail.iter().any(|a| {
        matches!(
            a.as_str(),
            "--old"
                | "--new"
                | "--find"
                | "--with"
                | "--append"
                | "--content"
                | "--spec"
                | "--verify"
                | "--stdin"
                | "--apply"
                | "--dry-run"
                | "--all"
                | "--rollback-on-fail"
                | "-h"
                | "--help"
        ) || a.starts_with("--old=")
            || a.starts_with("--new=")
            || a.starts_with("--find=")
            || a.starts_with("--with=")
            || a.starts_with("--append=")
            || a.starts_with("--content=")
            || a.starts_with("--spec=")
            || a.starts_with("--verify=")
            || a.starts_with('@')
    }) {
        return true;
    }
    tail.len() >= 2 && looks_like_patch_range_token(&tail[1])
}

fn is_bare_slice_tail(tail: &[String], cwd: &Path) -> bool {
    if tail.is_empty() || has_find_flags_for_subcmd(tail, false) {
        return false;
    }
    if tail
        .iter()
        .any(|a| matches!(a.as_str(), "-h" | "--help" | "--sig" | "--raw"))
        || tail.iter().all(|a| a.starts_with('-'))
    {
        return true;
    }
    let mut base_dir = cwd.to_path_buf();
    let mut first_pos: Option<&str> = None;
    let mut i = 0;
    while i < tail.len() {
        let a = tail[i].as_str();
        if matches!(a, "-d" | "--dir" | "--scope") {
            if let Some(d) = tail.get(i + 1) {
                base_dir = resolve_at(cwd, d);
                i += 2;
                continue;
            }
            return true;
        }
        if matches!(a, "-b" | "--budget" | "--token-budget" | "-C" | "--context") {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        first_pos = Some(a);
        break;
    }
    let Some(spec) = first_pos else {
        return true;
    };
    spec.contains(':')
        || spec.contains('#')
        || resolve_at(&base_dir, spec).is_file()
        || resolve_at(cwd, spec).is_file()
}

fn is_bare_dedup_tail(tail: &[String]) -> bool {
    !tail.is_empty()
        && matches!(
            tail[0].as_str(),
            "--reset" | "--status" | "--json" | "-j" | "-h" | "--help" | "reset" | "status"
        )
}

fn is_bare_map_tail(tail: &[String], cwd: &Path) -> bool {
    if tail.is_empty() || has_find_flags_for_subcmd(tail, false) {
        return false;
    }
    let mut i = 0;
    while i < tail.len() {
        let a = tail[i].as_str();
        if matches!(a, "-d" | "--depth" | "-n" | "--limit") {
            i += 2;
            continue;
        }
        if a.starts_with('-') || scope_exists_at(cwd, a) || a.contains(['/', '\\']) {
            i += 1;
            continue;
        }
        return false;
    }
    true
}

fn is_bare_impact_tail(tail: &[String], cwd: &Path) -> bool {
    if tail.is_empty() || has_find_flags_for_subcmd(tail, true) {
        return false;
    }
    let first = tail[0].as_str();
    first.starts_with('-')
        || first.starts_with("HEAD")
        || first.starts_with("origin/")
        || first == "main"
        || first == "master"
        || scope_exists_at(cwd, first)
        || first.contains(['/', '\\', '~', '^'])
}

fn is_bare_trace_tail(tail: &[String], cwd: &Path) -> bool {
    if tail.is_empty() || has_find_flags_for_subcmd(tail, false) {
        return false;
    }
    let first = tail[0].as_str();
    first.starts_with('-')
        || resolve_at(cwd, first).exists()
        || first.contains(['\n', '/', '\\', ':'])
        || first.ends_with(".log")
        || first.contains("error")
        || first.contains("panicked")
        || first.contains("Traceback")
}

fn parse_info_tail(tail: &[String]) -> Result<CommandMode, String> {
    let mut json = false;
    let mut agent = false;
    for a in tail {
        match a.as_str() {
            "-j" | "--json" => json = true,
            "-a" | "--agent" => agent = true,
            "-h" | "--help" => return Ok(CommandMode::Help),
            other => return Err(format!("unknown flag for info: {other}")),
        }
    }
    Ok(CommandMode::Info {
        json,
        agent,
        toon: false,
    })
}

fn parse_blast_tail(tail: &[String], cwd: &Path) -> Result<CommandMode, String> {
    if let Some(res) = blast::try_slice_fallback_from_blast_args(tail, cwd) {
        return Ok(match res.map_err(|e| with_subcmd_usage("slice", e))? {
            None => CommandMode::SliceHelp,
            Some(opts) => CommandMode::Slice(opts),
        });
    }
    Ok(
        match blast::parse_blast_args_at(tail, cwd).map_err(|e| with_subcmd_usage("blast", e))? {
            None => CommandMode::BlastHelp,
            Some(opts) => CommandMode::Blast(opts),
        },
    )
}

#[allow(dead_code)]
pub(crate) fn parse_args(args: &[String]) -> Result<CommandMode, String> {
    parse_args_at(args, Path::new("."))
}

pub(crate) fn parse_args_at(args: &[String], cwd: &Path) -> Result<CommandMode, String> {
    if args.is_empty() {
        return Ok(CommandMode::Help);
    }
    if args.len() == 1 && args[0].starts_with("--") {
        let key = match args[0].as_str() {
            "--patch" => Some("patch"),
            "--slice" => Some("slice"),
            "--blast" => Some("blast"),
            "--pack" => Some("pack"),
            "--brief" | "--context" => Some("brief"),
            "--rename" => Some("rename"),
            "--run" => Some("run"),
            _ => None,
        };
        if let Some(usage) = key.and_then(subcmd_usage) {
            return Ok(CommandMode::SubcmdUsage(usage));
        }
    }

    // 1. Canonical flag-first non-search modes (`--<mode>`, `-G`, `-h`, `-V`).
    match args[0].as_str() {
        "-h" | "--help" => return Ok(CommandMode::Help),
        "-V" | "--version" => return Ok(CommandMode::Version),
        "--doctor" => {
            if args[1..]
                .iter()
                .any(|a| matches!(a.as_str(), "-h" | "--help"))
            {
                return Ok(CommandMode::Help);
            }
            return Ok(CommandMode::Doctor);
        }
        "--debug-mode" => {
            let (action, json) = debug_log::parse_debug_mode_args(&args[1..])?;
            return Ok(CommandMode::DebugMode { action, json });
        }
        "--debug-log" => {
            let opts = debug_log::parse_debug_log_args(&args[1..])?;
            return Ok(CommandMode::DebugLog(opts));
        }
        "--setup" => {
            return Ok(match setup::parse_setup_args(&args[1..])? {
                None => CommandMode::SetupHelp,
                Some(opts) if opts.revert => CommandMode::Revert(opts.to_revert_opts()),
                Some(opts) => CommandMode::Setup(opts),
            });
        }
        "--revert" => {
            return Ok(match setup::parse_revert_args(&args[1..])? {
                None => CommandMode::RevertHelp,
                Some(opts) => CommandMode::Revert(opts),
            });
        }
        "--map" => {
            return Ok(
                match skeleton_map::parse_map_args_at(&args[1..], cwd)
                    .map_err(|e| with_subcmd_usage("map", e))?
                {
                    None => CommandMode::MapHelp,
                    Some(opts) => CommandMode::Map(opts),
                },
            );
        }
        "--blast" => return parse_blast_tail(&args[1..], cwd),
        "--patch" => {
            return Ok(
                match patch_check::parse_patch_args_at(&args[1..], cwd)
                    .map_err(|e| with_subcmd_usage("patch", e))?
                {
                    None => CommandMode::PatchHelp,
                    Some(opts) => CommandMode::Patch(opts),
                },
            );
        }
        "--pack" => {
            return Ok(
                match pack::parse_pack_args_at(&args[1..], cwd)
                    .map_err(|e| with_subcmd_usage("pack", e))?
                {
                    None => CommandMode::PackHelp,
                    Some(opts) => CommandMode::Pack(opts),
                },
            );
        }
        "--slice" => {
            return Ok(
                match slice::parse_slice_args_at(&args[1..], cwd)
                    .map_err(|e| with_subcmd_usage("slice", e))?
                {
                    None => CommandMode::SliceHelp,
                    Some(opts) => CommandMode::Slice(opts),
                },
            );
        }
        "--dedup" => return Ok(CommandMode::Dedup(args[1..].to_vec())),
        "--savings" => {
            return Ok(
                match savings::parse_savings_args(&args[1..])
                    .map_err(|e| with_subcmd_usage("savings", e))?
                {
                    None => CommandMode::SavingsHelp,
                    Some(opts) => CommandMode::Savings(opts),
                },
            );
        }
        "--claude-hook" => {
            return Ok(match claude_hook::parse_claude_hook_args(&args[1..])? {
                None => CommandMode::ClaudeHookHelp,
                Some(opts) => CommandMode::ClaudeHook(opts),
            });
        }
        "--exec-compact" => {
            return Ok(CommandMode::ExecCompact(args[1..].to_vec()));
        }
        "--trace" | "--diag" => {
            return Ok(
                match trace_diag::parse_trace_args_at(&args[1..], cwd)
                    .map_err(|e| with_subcmd_usage("trace", e))?
                {
                    None => CommandMode::TraceHelp,
                    Some(opts) => CommandMode::Trace(opts),
                },
            );
        }
        "--impact" | "--diff-blast" => {
            return Ok(
                match impact::parse_impact_args_at(&args[1..], cwd)
                    .map_err(|e| with_subcmd_usage("impact", e))?
                {
                    None => CommandMode::ImpactHelp,
                    Some(opts) => CommandMode::Impact(opts),
                },
            );
        }
        "--run" => {
            return Ok(
                match run_compress::parse_run_args_at(&args[1..], cwd)
                    .map_err(|e| with_subcmd_usage("run", e))?
                {
                    None => CommandMode::RunHelp,
                    Some(opts) => CommandMode::Run(opts),
                },
            );
        }
        "--brief" | "--context" => {
            return Ok(
                match brief::parse_brief_args_at(&args[1..], cwd)
                    .map_err(|e| with_subcmd_usage("brief", e))?
                {
                    None => CommandMode::BriefHelp,
                    Some(opts) => CommandMode::Brief(opts),
                },
            );
        }
        "--rename" => {
            return Ok(
                match rename::parse_rename_args_at(&args[1..], cwd)
                    .map_err(|e| with_subcmd_usage("rename", e))?
                {
                    None => CommandMode::RenameHelp,
                    Some(opts) => CommandMode::Rename(opts),
                },
            );
        }
        "--grep" | "-G" => {
            return Ok(
                match grep::parse_grep_args_at(&args[1..], cwd)
                    .map_err(|e| with_subcmd_usage("grep", e))?
                {
                    None => CommandMode::GrepHelp,
                    Some(opts) => CommandMode::Grep(opts),
                },
            );
        }
        "--status" | "--info" => return parse_info_tail(&args[1..]),
        "--roots" => {
            if args[1..]
                .iter()
                .any(|a| matches!(a.as_str(), "-h" | "--help"))
            {
                return Ok(CommandMode::Help);
            }
            let json = args[1..]
                .iter()
                .any(|a| matches!(a.as_str(), "-j" | "--json" | "-a" | "--agent"));
            return Ok(CommandMode::RootList { json });
        }
        "--root" => return parse_root_subcommand_at(&args[1..], cwd),
        "--sizes" | "--du" => {
            return parse_sizes_subcommand_at(&args[1..], cwd)
                .map_err(|e| with_subcmd_usage("sizes", e));
        }
        "--recent" => {
            return Ok(match parse_search_opts_at(&args[1..], true, cwd)? {
                None => CommandMode::Help,
                Some(opts) => CommandMode::Recent(opts),
            });
        }
        "--files" => {
            return Ok(
                match parse_search_opts_at_mode(&args[1..], false, true, cwd)
                    .map_err(|e| with_subcmd_usage("files", e))?
                {
                    None => CommandMode::Help,
                    Some(opts) => CommandMode::Find(opts),
                },
            );
        }
        _ => {}
    }

    // 2. Guarded multi-arg agent verbs (`args.len() >= 2` only; 100% of bare 1-word queries
    //    fall through to `CommandMode::Find` so bare words never collide with filename search).
    if args.len() >= 2 && !args[0].starts_with('-') {
        let tail = &args[1..];
        match args[0].as_str() {
            "setup" if is_bare_setup_tail(tail) => {
                return Ok(match setup::parse_setup_args(tail)? {
                    None => CommandMode::SetupHelp,
                    Some(opts) if opts.revert => CommandMode::Revert(opts.to_revert_opts()),
                    Some(opts) => CommandMode::Setup(opts),
                });
            }
            "g" | "grep" if !has_strict_find_only_flags_or_find_type(tail) => {
                return Ok(
                    match grep::parse_grep_args_at(tail, cwd)
                        .map_err(|e| with_subcmd_usage("grep", e))?
                    {
                        None => CommandMode::GrepHelp,
                        Some(opts) => CommandMode::Grep(opts),
                    },
                );
            }
            "status" if is_bare_status_tail(tail) => return parse_info_tail(tail),
            "root" if is_bare_root_tail(tail) => return parse_root_subcommand_at(tail, cwd),
            "recent" if is_bare_recent_tail(tail) => {
                return Ok(match parse_search_opts_at(tail, true, cwd)? {
                    None => CommandMode::Help,
                    Some(opts) => CommandMode::Recent(opts),
                });
            }
            "sizes" if is_bare_sizes_tail(tail, cwd) => {
                return parse_sizes_subcommand_at(tail, cwd)
                    .map_err(|e| with_subcmd_usage("sizes", e));
            }
            "savings" if is_bare_savings_tail(tail) => {
                return Ok(
                    match savings::parse_savings_args(tail)
                        .map_err(|e| with_subcmd_usage("savings", e))?
                    {
                        None => CommandMode::SavingsHelp,
                        Some(opts) => CommandMode::Savings(opts),
                    },
                );
            }
            "run" if is_bare_run_tail(tail) => {
                return Ok(
                    match run_compress::parse_run_args_at(tail, cwd)
                        .map_err(|e| with_subcmd_usage("run", e))?
                    {
                        None => CommandMode::RunHelp,
                        Some(opts) => CommandMode::Run(opts),
                    },
                );
            }
            "patch" if is_bare_patch_tail(tail) => {
                return Ok(
                    match patch_check::parse_patch_args_at(tail, cwd)
                        .map_err(|e| with_subcmd_usage("patch", e))?
                    {
                        None => CommandMode::PatchHelp,
                        Some(opts) => CommandMode::Patch(opts),
                    },
                );
            }
            "slice" if is_bare_slice_tail(tail, cwd) => {
                return Ok(
                    match slice::parse_slice_args_at(tail, cwd)
                        .map_err(|e| with_subcmd_usage("slice", e))?
                    {
                        None => CommandMode::SliceHelp,
                        Some(opts) => CommandMode::Slice(opts),
                    },
                );
            }
            "dedup" if is_bare_dedup_tail(tail) => return Ok(CommandMode::Dedup(tail.to_vec())),
            "map" if is_bare_map_tail(tail, cwd) => {
                return Ok(
                    match skeleton_map::parse_map_args_at(tail, cwd)
                        .map_err(|e| with_subcmd_usage("map", e))?
                    {
                        None => CommandMode::MapHelp,
                        Some(opts) => CommandMode::Map(opts),
                    },
                );
            }
            "impact" if is_bare_impact_tail(tail, cwd) => {
                return Ok(
                    match impact::parse_impact_args_at(tail, cwd)
                        .map_err(|e| with_subcmd_usage("impact", e))?
                    {
                        None => CommandMode::ImpactHelp,
                        Some(opts) => CommandMode::Impact(opts),
                    },
                );
            }
            "trace" if is_bare_trace_tail(tail, cwd) => {
                return Ok(
                    match trace_diag::parse_trace_args_at(tail, cwd)
                        .map_err(|e| with_subcmd_usage("trace", e))?
                    {
                        None => CommandMode::TraceHelp,
                        Some(opts) => CommandMode::Trace(opts),
                    },
                );
            }
            "blast" if !has_find_flags_for_subcmd(tail, true) => {
                return parse_blast_tail(tail, cwd);
            }
            "pack" if !has_find_flags_for_subcmd(tail, false) => {
                return Ok(
                    match pack::parse_pack_args_at(tail, cwd)
                        .map_err(|e| with_subcmd_usage("pack", e))?
                    {
                        None => CommandMode::PackHelp,
                        Some(opts) => CommandMode::Pack(opts),
                    },
                );
            }
            "brief" if !has_find_flags_for_subcmd(tail, false) => {
                return Ok(
                    match brief::parse_brief_args_at(tail, cwd)
                        .map_err(|e| with_subcmd_usage("brief", e))?
                    {
                        None => CommandMode::BriefHelp,
                        Some(opts) => CommandMode::Brief(opts),
                    },
                );
            }
            "rename" if !has_find_flags_for_subcmd(tail, false) => {
                return Ok(
                    match rename::parse_rename_args_at(tail, cwd)
                        .map_err(|e| with_subcmd_usage("rename", e))?
                    {
                        None => CommandMode::RenameHelp,
                        Some(opts) => CommandMode::Rename(opts),
                    },
                );
            }
            _ => {}
        }
    }

    // `hyp -b --sizes DIR`, `hyp -b sizes DIR`, `hyp -a sizes`: sizes flags before `--sizes`/`sizes`.
    if let Some(k) = args
        .iter()
        .position(|a| matches!(a.as_str(), "--sizes" | "--du" | "sizes"))
        && k > 0
        && args[..k].iter().all(|a| is_sizes_flag(a))
    {
        let mut rest: Vec<String> = args[..k].to_vec();
        rest.extend_from_slice(&args[k + 1..]);
        return parse_sizes_subcommand_at(&rest, cwd).map_err(|e| with_subcmd_usage("sizes", e));
    }

    let ddash = args.iter().position(|a| a == "--").unwrap_or(args.len());
    if let Some(pos) = args[..ddash]
        .iter()
        .position(|a| matches!(a.as_str(), "--grep" | "-G"))
    {
        let mut rest = args.to_vec();
        rest.remove(pos);
        return Ok(
            match grep::parse_grep_args_at(&rest, cwd).map_err(|e| with_subcmd_usage("grep", e))? {
                None => CommandMode::GrepHelp,
                Some(opts) => CommandMode::Grep(opts),
            },
        );
    }
    if let Some(pos) = args[..ddash].iter().position(|a| a == "--recent") {
        let mut rest = args.to_vec();
        rest.remove(pos);
        return Ok(match parse_search_opts_at(&rest, true, cwd)? {
            None => CommandMode::Help,
            Some(opts) => CommandMode::Recent(opts),
        });
    }
    if has_unmistakable_grep_flags(&args[..ddash]) {
        return Ok(
            match grep::parse_grep_args_at(args, cwd).map_err(|e| with_subcmd_usage("grep", e))? {
                None => CommandMode::GrepHelp,
                Some(opts) => CommandMode::Grep(opts),
            },
        );
    }

    match parse_search_opts_at(args, false, cwd)? {
        None => Ok(CommandMode::Help),
        Some(opts) => Ok(CommandMode::Find(opts)),
    }
}

pub(crate) fn parse_args_for_prog_at(
    prog: &str,
    args: &[String],
    cwd: &Path,
) -> Result<CommandMode, String> {
    match prog {
        "hgrep" => {
            if args.len() == 1 && matches!(args[0].as_str(), "-V" | "--version") {
                return Ok(CommandMode::Version);
            }
            Ok(
                match grep::parse_grep_args_at(args, cwd)
                    .map_err(|e| with_subcmd_usage("grep", e))?
                {
                    None => CommandMode::GrepHelp,
                    Some(opts) => CommandMode::Grep(opts),
                },
            )
        }
        "hfind" => {
            if args.is_empty() {
                return Ok(CommandMode::Help);
            }
            if args.len() == 1 && matches!(args[0].as_str(), "-V" | "--version") {
                return Ok(CommandMode::Version);
            }
            match parse_search_opts_at(args, false, cwd)? {
                None => Ok(CommandMode::Help),
                Some(mut opts) => {
                    opts.pure_find = true;
                    Ok(CommandMode::Find(opts))
                }
            }
        }
        _ => parse_args_at(args, cwd),
    }
}

fn parse_root_subcommand_at(args: &[String], cwd: &Path) -> Result<CommandMode, String> {
    let mut json = false;
    let mut no_wait = false;
    let mut pos = Vec::new();
    for a in args {
        match a.as_str() {
            "-j" | "--json" | "-a" | "--agent" => json = true,
            "--no-wait" => no_wait = true,
            "-h" | "--help" => return Ok(CommandMode::Help),
            _ => pos.push(a.as_str()),
        }
    }
    match pos.first().copied().unwrap_or("list") {
        "list" | "ls" => Ok(CommandMode::RootList { json }),
        "add" => {
            let Some(&raw) = pos.get(1) else {
                return Err("expected 'root add <PATH>'".into());
            };
            let path = canonical_dir_at(cwd, raw)?;
            Ok(CommandMode::RootAdd { path, json })
        }
        "remove" | "rm" => {
            let Some(&raw) = pos.get(1) else {
                return Err("expected 'root remove <PATH>'".into());
            };
            // A root whose drive is gone cannot be canonicalized: the helper still has it in
            // its list, so send the absolute path as typed and let the helper match it.
            let resolved = resolve_at(cwd, raw);
            let path = fs::canonicalize(&resolved)
                .map(client::strip_verbatim_prefix)
                .or_else(|_| std::path::absolute(&resolved))
                .map_err(|e| format!("cannot resolve path '{raw}': {e}"))?;
            Ok(CommandMode::RootRemove { path, json })
        }
        "content" => {
            let action = match pos.get(1).copied() {
                None | Some("status") => "status",
                Some("on") => "on",
                Some("off") => "off",
                Some("rebuild") => "rebuild",
                Some(other) => {
                    return Err(format!(
                        "unknown root content action '{other}' (expected status, on, off, rebuild)"
                    ));
                }
            };
            let root = pos
                .get(2)
                .map(|raw| canonical_dir_at(cwd, raw))
                .transpose()?;
            Ok(CommandMode::RootContent {
                action,
                root,
                json,
                no_wait,
            })
        }
        other if pos.get(1).copied() == Some("content") => {
            let root = Some(canonical_dir_at(cwd, other)?);
            let action = match pos.get(2).copied() {
                None | Some("status") => "status",
                Some("on") => "on",
                Some("off") => "off",
                Some("rebuild") => "rebuild",
                Some(act) => {
                    return Err(format!(
                        "unknown root content action '{act}' (expected status, on, off, rebuild)"
                    ));
                }
            };
            Ok(CommandMode::RootContent {
                action,
                root,
                json,
                no_wait,
            })
        }
        other => Err(format!(
            "unknown root subcommand '{other}' (expected list, add, remove, content)"
        )),
    }
}

/// The `root add` line: the status, and whether the helper will serve the root again after it
/// restarts (it keeps added roots in its cache folder, hyperdrive#58).
fn root_add_line(reply: &Value) -> String {
    let mut line = format!(
        "root {}: {}",
        reply["root"].as_str().unwrap_or("-"),
        reply["status"].as_str().unwrap_or("ok")
    );
    match reply["remembered"].as_bool() {
        Some(true) => line.push_str(" (kept across helper restarts)"),
        Some(false) => line.push_str(" (this helper run only: the root list was not saved)"),
        None => {}
    }
    line
}

fn root_remove_line(reply: &Value) -> String {
    let root = reply["root"].as_str().unwrap_or("-");
    if reply["forgotten"] == true {
        return format!("forgot root {root} (it was not mounted)");
    }
    format!(
        "removed root {root} (closed={})",
        reply["closed"].as_bool().unwrap_or(false)
    )
}

/// Long `sizes` flags, `du` and agent spellings. `-s`, `-L` and `--apparent-size` are
/// accepted for `du` compatibility: sizes are always per-folder totals of apparent file sizes
/// and the index never follows symlinks.
const SIZES_LONG_FLAGS: [&str; 12] = [
    "--bytes",
    "--human-readable",
    "--summarize",
    "--dereference",
    "--apparent-size",
    "--json",
    "--agent",
    "--no-wait",
    "--total",
    "--si",
    "--include-artifacts",
    "--hidden",
];

/// Short `sizes` flags; they may be clustered (`-sb`, `-shL`).
const SIZES_SHORT_FLAGS: &str = "bhsLja";

pub(crate) fn is_sizes_flag(arg: &str) -> bool {
    arg == "-."
        || SIZES_LONG_FLAGS.contains(&arg)
        || arg.starts_with("--depth=")
        || arg.starts_with("--max-depth=")
        || arg.starts_with("--top=")
        || arg.strip_prefix('-').is_some_and(|c| {
            !c.is_empty()
                && !c.starts_with('-')
                && c.chars().all(|ch| SIZES_SHORT_FLAGS.contains(ch))
        })
}

fn parse_sizes_depth(raw: &str, flag: &str) -> Result<Option<usize>, String> {
    let n: usize = raw
        .parse()
        .map_err(|_| format!("invalid {flag} value: '{raw}' (expected integer 0..=3)"))?;
    if n == 0 {
        Ok(None)
    } else {
        Ok(Some(n.clamp(1, 3)))
    }
}

fn parse_sizes_top(raw: &str) -> Result<usize, String> {
    let k: usize = raw
        .parse()
        .map_err(|_| format!("invalid --top value: '{raw}' (expected integer 1..=64)"))?;
    if k == 0 {
        return Err("--top must be >= 1".into());
    }
    Ok(k.clamp(1, 64))
}

fn parse_sizes_subcommand_at(args: &[String], cwd: &Path) -> Result<CommandMode, String> {
    let mut json = false;
    let mut agent = false;
    let mut bytes = false;
    let mut explicit_human_units = false;
    let mut explicit_summarize = false;
    let mut depth: Option<usize> = None;
    let mut top: Option<usize> = None;
    let mut no_wait = false;
    let mut raw_paths = Vec::new();
    let mut after_ddash = false;
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if after_ddash {
            raw_paths.push(a.as_str());
            i += 1;
            continue;
        }
        match a.as_str() {
            "--" => after_ddash = true,
            "--help" => return Ok(CommandMode::Help),
            "-j" | "--json" => json = true,
            "-a" | "--agent" => agent = true,
            "-b" | "--bytes" => {
                bytes = true;
                explicit_human_units = false;
            }
            "-h" | "--human-readable" | "--si" => {
                bytes = false;
                explicit_human_units = true;
            }
            "-s" | "--summarize" => {
                explicit_summarize = true;
                depth = None;
            }
            "-d" | "--depth" | "--max-depth" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| format!("expected integer after {a}"))?;
                match parse_sizes_depth(v, a)? {
                    Some(d) => {
                        depth = Some(d);
                        explicit_summarize = false;
                    }
                    None => {
                        explicit_summarize = true;
                        depth = None;
                    }
                }
            }
            s if s.starts_with("--depth=") => {
                let v = &s["--depth=".len()..];
                match parse_sizes_depth(v, "--depth")? {
                    Some(d) => {
                        depth = Some(d);
                        explicit_summarize = false;
                    }
                    None => {
                        explicit_summarize = true;
                        depth = None;
                    }
                }
            }
            s if s.starts_with("--max-depth=") => {
                let v = &s["--max-depth=".len()..];
                match parse_sizes_depth(v, "--max-depth")? {
                    Some(d) => {
                        depth = Some(d);
                        explicit_summarize = false;
                    }
                    None => {
                        explicit_summarize = true;
                        depth = None;
                    }
                }
            }
            s if s.starts_with("-d")
                && s.len() > 2
                && s[2..].bytes().all(|b| b.is_ascii_digit()) =>
            {
                match parse_sizes_depth(&s[2..], "-d")? {
                    Some(d) => {
                        depth = Some(d);
                        explicit_summarize = false;
                    }
                    None => {
                        explicit_summarize = true;
                        depth = None;
                    }
                }
            }
            "--top" => {
                i += 1;
                let v = args.get(i).ok_or("expected integer after --top")?;
                top = Some(parse_sizes_top(v)?);
            }
            s if s.starts_with("--top=") => {
                top = Some(parse_sizes_top(&s["--top=".len()..])?);
            }
            "-L"
            | "--dereference"
            | "--apparent-size"
            | "-c"
            | "--total"
            | "--include-artifacts"
            | "--hidden"
            | "-." => {}
            "--no-wait" => no_wait = true,
            s if s.starts_with('-') && s.len() > 1 && is_sizes_flag(s) => {
                for ch in s[1..].chars() {
                    match ch {
                        'b' => {
                            bytes = true;
                            explicit_human_units = false;
                        }
                        'h' => {
                            bytes = false;
                            explicit_human_units = true;
                        }
                        's' => {
                            explicit_summarize = true;
                            depth = None;
                        }
                        'j' => json = true,
                        'a' => agent = true,
                        _ => {}
                    }
                }
            }
            s if s.starts_with('-') && s.len() > 1 => {
                return Err(format!(
                    "unknown sizes flag: {s} (sizes takes -b/--bytes, -h, -s, -d/--depth, --max-depth, --top, -L, -j, -a, --no-wait)"
                ));
            }
            s => raw_paths.push(s),
        }
        i += 1;
    }
    if agent && !explicit_human_units {
        bytes = true;
    }
    let explicit_paths = !raw_paths.is_empty();
    let mut paths = Vec::new();
    if raw_paths.is_empty() {
        paths.push(canonical_dir_at(cwd, ".")?);
    } else {
        for raw in raw_paths {
            let canon = canonical_path_at(cwd, raw)?;
            if !paths.contains(&canon) {
                paths.push(canon);
            }
        }
    }
    Ok(CommandMode::Sizes {
        paths,
        json,
        agent,
        auto_agent: false,
        toon: false,
        bytes,
        explicit_human_units,
        explicit_summarize,
        depth,
        top,
        explicit_paths,
        no_wait,
    })
}

#[allow(dead_code)]
pub(crate) fn parse_search_opts(
    args: &[String],
    is_recent: bool,
) -> Result<Option<SearchOpts>, String> {
    parse_search_opts_at(args, is_recent, Path::new("."))
}

pub(crate) fn parse_search_opts_at(
    args: &[String],
    is_recent: bool,
    cwd: &Path,
) -> Result<Option<SearchOpts>, String> {
    parse_search_opts_at_mode(args, is_recent, false, cwd)
}

fn parse_search_opts_at_mode(
    args: &[String],
    is_recent: bool,
    is_files: bool,
    cwd: &Path,
) -> Result<Option<SearchOpts>, String> {
    let mut opts = SearchOpts {
        is_files,
        ..SearchOpts::default()
    };
    let mut i = 0;
    let mut after_ddash = false;

    let next_val = |idx: &mut usize, flag: &str| -> Result<String, String> {
        *idx += 1;
        args.get(*idx)
            .cloned()
            .ok_or_else(|| format!("missing value for {flag}"))
    };

    while i < args.len() {
        let arg = &args[i];
        if after_ddash {
            opts.positionals.push(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "--" => after_ddash = true,
            "-h" | "--help" => return Ok(None),
            "-e" | "--ext" | "--extension" => opts.exts.push(parse_ext(&next_val(&mut i, arg)?)?),
            "-t" | "--type" => {
                let val = next_val(&mut i, arg)?;
                opts.kind = Some(parse_kind(&val)?);
            }
            "-g" | "--glob" => {
                let val = next_val(&mut i, arg)?;
                if let Some(neg) = val.strip_prefix('!')
                    && !neg.is_empty()
                {
                    opts.not_globs.push(neg.to_owned());
                } else {
                    opts.globs.push(val);
                }
            }
            "--not-glob" => opts.not_globs.push(next_val(&mut i, arg)?),
            "--name-is" | "--exact" => opts.name_is.push(next_val(&mut i, arg)?),
            "-E" | "--exclude" => opts.exclude_path_words.push(next_val(&mut i, arg)?),
            "--not-word" => opts.not_words.push(next_val(&mut i, arg)?),
            "-p" | "--words-in-path" => opts.words_in_path = true,
            "--prefix" => opts.prefix = Some(next_val(&mut i, arg)?),
            "--suffix" => opts.suffix = Some(next_val(&mut i, arg)?),
            "--size-min" => {
                let val = next_val(&mut i, arg)?;
                opts.size_min = Some(format::parse_size_bytes(&val)?);
            }
            "--size-max" => {
                let val = next_val(&mut i, arg)?;
                opts.size_max = Some(format::parse_size_bytes(&val)?);
            }
            "--mtime-min" => {
                let val = next_val(&mut i, arg)?;
                opts.mtime_min = Some(
                    val.parse::<i64>()
                        .map_err(|_| format!("invalid --mtime-min: {val}"))?,
                );
            }
            "--mtime-max" => {
                let val = next_val(&mut i, arg)?;
                opts.mtime_max = Some(
                    val.parse::<i64>()
                        .map_err(|_| format!("invalid --mtime-max: {val}"))?,
                );
            }
            "--changed-within" | "--since" => {
                let val = next_val(&mut i, arg)?;
                let secs = format::parse_duration_secs(&val)?;
                if is_recent {
                    opts.since_secs = Some(secs);
                } else {
                    opts.mtime_min = Some(format::now_unix().saturating_sub(secs as i64));
                }
            }
            "-H" | "-." | "--hidden" => opts.hidden = true,
            "-c" | "--cwd" => opts.use_cwd = true,
            "-d" | "--dir" | "--scope" | "--search-path" => {
                let val = next_val(&mut i, arg)?;
                opts.push_scope(canonical_dir_at(cwd, &val)?);
            }
            "-l" | "-n" | "--limit" | "--max-results" => {
                opts.limit = Some(parse_limit(&next_val(&mut i, arg)?)?);
            }
            "--offset" => {
                let val = next_val(&mut i, arg)?;
                let n: u64 = val.parse().map_err(|_| format!("invalid offset: {val}"))?;
                opts.offset = Some(n);
            }
            "--dmenu" => opts.dmenu = true,
            "-0" | "--print0" => opts.print0 = true,
            "-L" | "--long" => opts.long = true,
            "-j" | "--json" => opts.json = true,
            "-a" | "--agent" => {
                opts.json = true;
                opts.agent = true;
            }
            "--include-artifacts" => opts.include_artifacts = true,
            "--no-wait" => opts.no_wait = true,
            s if s.starts_with('-') && s.len() > 1 => {
                if let Some(rest) = s.strip_prefix("-e") {
                    opts.exts.push(parse_ext(rest)?);
                } else if let Some(rest) = s.strip_prefix("-t") {
                    opts.kind = Some(parse_kind(rest)?);
                } else if let Some(rest) = s.strip_prefix("-n").or_else(|| s.strip_prefix("-l")) {
                    opts.limit = Some(parse_limit(rest)?);
                } else {
                    return Err(format!("unknown flag: {s} (see '--help')"));
                }
            }
            _ => opts.positionals.push(arg.clone()),
        }
        i += 1;
    }

    opts.cwd = canonical_dir_at(cwd, ".")
        .ok()
        .or_else(|| Some(cwd.to_path_buf()));

    if opts.scope.is_none() && opts.use_cwd {
        opts.scope = Some(canonical_dir_at(cwd, ".")?);
    }

    let has_named_filter = !opts.exts.is_empty()
        || !opts.globs.is_empty()
        || !opts.name_is.is_empty()
        || opts.prefix.is_some()
        || opts.suffix.is_some()
        || opts.size_min.is_some()
        || opts.size_max.is_some()
        || opts.mtime_min.is_some()
        || opts.mtime_max.is_some();

    // Resolve trailing `[SCOPE...]` positionals (existing directories) into one or more scopes.
    let mut trailing_dirs: Vec<PathBuf> = Vec::new();
    let allow_pop_last = is_recent || is_files || has_named_filter;
    let can_pop_trailing = allow_pop_last || opts.scope.is_none();
    while can_pop_trailing && !opts.positionals.is_empty() {
        let can_pop = if opts.positionals.len() >= 2 {
            true
        } else {
            allow_pop_last
        };
        if !can_pop {
            break;
        }
        let last = opts.positionals.last().unwrap();
        if resolve_at(cwd, last).is_dir() {
            let popped = opts.positionals.pop().unwrap();
            trailing_dirs.push(canonical_dir_at(cwd, &popped)?);
        } else if opts.positionals.len() >= 2 || is_recent || is_files {
            match resolve_workspace_subdir_checked_at(cwd, last) {
                Ok(Some(ws_dir)) => {
                    opts.positionals.pop();
                    trailing_dirs.push(ws_dir);
                }
                Err(ambig) if is_recent || is_files => return Err(ambig),
                _ => break,
            }
        } else {
            break;
        }
    }
    trailing_dirs.reverse();
    for dir in trailing_dirs {
        opts.push_scope(dir);
    }
    if opts.all_scopes().len() > 16 {
        return Err(format!(
            "too many path arguments: {} (max 16)",
            opts.all_scopes().len()
        ));
    }
    if is_files {
        if opts.scope.is_none() {
            opts.scope = Some(canonical_dir_at(cwd, ".")?);
        }
        if opts.kind.is_none() {
            opts.kind = Some("file");
        }
    }

    Ok(Some(opts))
}

fn path_contains_dot_component(path: &Path) -> bool {
    path.components().any(
        |c| matches!(c, Component::Normal(name) if name.as_encoded_bytes().first() == Some(&b'.')),
    )
}

fn build_find_or_recent_request(
    opts: &SearchOpts,
    is_recent: bool,
) -> Result<(Value, bool), String> {
    let mut words: Vec<String> = Vec::new();
    let mut auto_words_in_path = opts.words_in_path;

    for token in &opts.positionals {
        if token.contains('/') || (cfg!(windows) && token.contains('\\')) {
            auto_words_in_path = true;
            for part in token.split(['/', '\\']).filter(|p| !p.trim().is_empty()) {
                words.push(part.to_owned());
            }
        } else {
            for part in token.split_whitespace() {
                words.push(part.to_owned());
            }
        }
    }

    let q = if words.is_empty() {
        String::new()
    } else {
        words.remove(0)
    };

    let mut not_path_words = opts.exclude_path_words.clone();
    if opts.agent && !opts.include_artifacts {
        for artifact in DEFAULT_AGENT_ARTIFACTS {
            if not_path_words.len() < 32 && !not_path_words.iter().any(|w| w == artifact) {
                not_path_words.push(artifact.to_owned());
            }
        }
    }

    let auto_dot_scope = opts
        .scope
        .as_deref()
        .is_some_and(path_contains_dot_component);
    let show_hidden = opts.hidden || auto_dot_scope;

    let mut req = if is_recent {
        json!({
            "op": "recent",
            "since_secs": opts.since_secs.unwrap_or(300),
            "limit": opts.limit.unwrap_or(DEFAULT_LIMIT),
            "show_hidden": show_hidden,
        })
    } else {
        json!({
            "op": "find",
            "limit": opts.limit.unwrap_or(DEFAULT_LIMIT),
            "finder_hidden": false,
            "show_hidden": show_hidden,
        })
    };

    let has_query = !q.is_empty() || !words.is_empty();
    if !q.is_empty() {
        req["q"] = q.into();
    }
    if !words.is_empty() {
        req["words"] = words.into();
    }
    if !opts.not_words.is_empty() {
        req["not_words"] = opts.not_words.clone().into();
    }
    if !not_path_words.is_empty() {
        req["not_path_words"] = not_path_words.into();
    }
    if auto_words_in_path {
        req["words_in_path"] = true.into();
    }
    if !opts.name_is.is_empty() {
        req["name_is"] = opts.name_is.clone().into();
    }
    let has_positive_filter = has_query
        || !opts.exts.is_empty()
        || !opts.globs.is_empty()
        || !opts.name_is.is_empty()
        || opts.prefix.is_some()
        || opts.suffix.is_some()
        || opts.size_min.is_some()
        || opts.size_max.is_some()
        || opts.mtime_min.is_some()
        || opts.mtime_max.is_some();

    let mut globs = opts.globs.clone();
    if opts.is_files && !is_recent && !has_positive_filter {
        globs.push("*".to_owned());
    }
    let mut not_globs = opts.not_globs.clone();
    if opts.agent
        && !opts.include_artifacts
        && let Some(scope_dir) = opts.scope.as_deref()
    {
        for ng in multi_scope::cachedir_tag_not_globs(scope_dir) {
            if !not_globs.contains(&ng) {
                not_globs.push(ng);
            }
        }
    }

    if !globs.is_empty() {
        req["globs"] = grep::union_positive_globs_for_wire(&globs).into();
    }
    if !not_globs.is_empty() {
        req["not_globs"] = not_globs.into();
    }
    if opts.exts.len() == 1 {
        req["ext"] = opts.exts[0].clone().into();
    } else if opts.exts.len() > 1 {
        req["exts"] = opts.exts.clone().into();
    }
    if let Some(kind) = opts.kind {
        req["kind"] = kind.into();
    }
    if let Some(prefix) = &opts.prefix {
        req["prefix"] = prefix.clone().into();
    }
    if let Some(suffix) = &opts.suffix {
        req["suffix"] = suffix.clone().into();
    }
    if let Some(lo) = opts.size_min {
        req["size_min"] = lo.into();
    }
    if let Some(hi) = opts.size_max {
        req["size_max"] = hi.into();
    }
    if let Some(lo) = opts.mtime_min {
        req["mtime_min"] = lo.into();
    }
    if let Some(hi) = opts.mtime_max {
        req["mtime_max"] = hi.into();
    }
    if let Some(scope) = &opts.scope {
        req["scope"] = scope.to_string_lossy().into_owned().into();
    }
    if !is_recent {
        if let Some(off) = opts.offset {
            req["offset"] = off.into();
        }
        if opts.json || opts.agent {
            req["heatmap"] = 8.into();
        }
    }

    Ok((req, show_hidden))
}

pub(crate) fn is_grep_invocation(args: &[String]) -> bool {
    if matches!(args.first().map(String::as_str), Some("--grep" | "-G")) {
        return true;
    }
    if args.len() >= 2
        && matches!(args[0].as_str(), "grep" | "g")
        && !has_strict_find_only_flags_or_find_type(&args[1..])
    {
        return true;
    }
    let ddash = args.iter().position(|a| a == "--").unwrap_or(args.len());
    args[..ddash]
        .iter()
        .any(|a| matches!(a.as_str(), "--grep" | "-G"))
}

pub(crate) fn is_grep_invocation_for_prog(prog: &str, args: &[String]) -> bool {
    prog == "hgrep" || is_grep_invocation(args)
}

/// Exit code of a command line that does not parse: 2 for usage and flag errors, as in grep
/// and du; 1 when a named path does not exist or is not a folder.
pub(crate) fn parse_error_code(raw_args: &[String], err: &str) -> i32 {
    parse_error_code_for_prog("hyp", raw_args, err)
}

pub(crate) fn parse_error_code_for_prog(prog: &str, raw_args: &[String], err: &str) -> i32 {
    if is_grep_invocation_for_prog(prog, raw_args) {
        return 2;
    }
    if err.starts_with("cannot resolve path")
        || err.starts_with("ambiguous workspace path")
        || err.contains("is not a directory")
    {
        1
    } else {
        2
    }
}

pub(crate) fn merge_dedup(
    mut parsed: session_dedup::DedupPolicy,
    override_policy: Option<session_dedup::DedupPolicy>,
) -> session_dedup::DedupPolicy {
    if let Some(o) = override_policy {
        parsed.full |= o.full;
        parsed.explicit_dedup |= o.explicit_dedup;
    }
    parsed
}

pub(crate) fn apply_json_override(mode: &mut CommandMode, raw_json: bool) {
    match mode {
        CommandMode::Grep(o) => {
            o.toon = false;
            if raw_json
                || (!o.agent
                    && !o.json
                    && !o.pipe
                    && !o.vimgrep
                    && !o.print0
                    && !o.quiet
                    && !o.only_matching
                    && !o.no_filename)
            {
                o.json = true;
            }
        }
        CommandMode::Find(opts) | CommandMode::Recent(opts) => {
            opts.toon = false;
            opts.json = true;
            if raw_json {
                opts.agent = false;
            }
        }
        CommandMode::Sizes { json, toon, .. } => {
            *toon = false;
            if raw_json {
                *json = true;
            }
        }
        CommandMode::Map(opts) => opts.json = true,
        CommandMode::Info { json, toon, .. } => {
            *toon = false;
            *json = true;
        }
        CommandMode::RootList { json }
        | CommandMode::RootAdd { json, .. }
        | CommandMode::RootRemove { json, .. }
        | CommandMode::RootContent { json, .. } => *json = true,
        CommandMode::Savings(opts) => opts.json = true,
        CommandMode::Blast(opts) => {
            opts.toon = false;
            opts.json = true;
        }
        CommandMode::Patch(opts) => {
            opts.toon = false;
            opts.json = true;
        }
        CommandMode::Pack(opts) => {
            opts.toon = false;
            opts.json = true;
        }
        CommandMode::Slice(opts) => {
            opts.toon = false;
            opts.json = true;
        }
        CommandMode::Trace(opts) => {
            opts.toon = false;
            opts.json = true;
        }
        CommandMode::Impact(opts) => {
            opts.toon = false;
            opts.json = true;
        }
        CommandMode::Run(opts) => {
            opts.toon = false;
            opts.json = true;
        }
        CommandMode::Brief(opts) => {
            opts.toon = false;
            opts.json = true;
        }
        CommandMode::Rename(opts) => {
            opts.toon = false;
            opts.json = true;
        }
        _ => {}
    }
}

thread_local! {
    static IN_HEADLESS_EVAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// True while executing inside `eval_cli_query_with_client` (headless/MCP mode), where reading
/// `std::io::stdin()` is strictly forbidden to prevent deadlocking the MCP JSON-RPC pipe.
pub(crate) fn is_headless_eval() -> bool {
    IN_HEADLESS_EVAL.with(std::cell::Cell::get)
}

struct HeadlessEvalGuard(bool);

impl HeadlessEvalGuard {
    fn enter(headless: bool) -> Self {
        let prev = IN_HEADLESS_EVAL.with(|c| {
            let old = c.get();
            if headless {
                c.set(true);
            }
            old
        });
        Self(prev)
    }
}

impl Drop for HeadlessEvalGuard {
    fn drop(&mut self) {
        IN_HEADLESS_EVAL.with(|c| c.set(self.0));
    }
}

fn headless_exec_disabled() -> bool {
    env::var_os("HYP_MCP_NO_EXEC").is_some_and(|v| v == "1")
        || env::var_os("HYP_MCP_ALLOW_EXEC").is_some_and(|v| v == "0")
}

pub(crate) fn guard_headless_mode(mode: &CommandMode) -> Result<(), String> {
    match mode {
        CommandMode::Setup(_) => Err("setup cannot run in headless mode".into()),
        CommandMode::Revert(_) => Err("revert cannot run in headless mode".into()),
        CommandMode::ClaudeHook(_) => Err("claude-hook cannot run in headless mode".into()),
        CommandMode::Trace(opts) if opts.input.is_none() => Err(with_subcmd_usage(
            "trace",
            "trace requires log text or a file path in headless mode".into(),
        )),
        CommandMode::Patch(opts)
            if opts.verify.is_some() && !opts.dry_run && headless_exec_disabled() =>
        {
            Err("patch --verify is disabled in headless/MCP mode (HYP_MCP_NO_EXEC=1)".into())
        }
        // Reject every stdin-reading patch form in headless mode (`--apply` without `--spec`,
        // `--dry-run` with no target/spec/old, or positional line-range without `--content`).
        // Standalone `patch --verify [CMD]` (with `!opts.dry_run`) routes to verify-only without
        // touching stdin; flagless-stdin `--old/--new` edits (`start_line == 0`) stay permitted.
        CommandMode::Patch(opts)
            if (opts.apply && opts.spec.is_none())
                || (opts.raw_path.is_empty()
                    && opts.spec.is_none()
                    && opts.old.is_none()
                    && (opts.verify.is_none() || opts.dry_run))
                || (!opts.raw_path.is_empty()
                    && opts.start_line > 0
                    && opts.content.is_none()
                    && !opts.dry_run) =>
        {
            Err(with_subcmd_usage(
                "patch",
                "patch requires --old/--new, --content, --spec, or --verify in headless mode"
                    .into(),
            ))
        }
        CommandMode::Run(_) if headless_exec_disabled() => {
            Err("run is disabled in headless/MCP mode (HYP_MCP_NO_EXEC=1)".into())
        }
        CommandMode::ExecCompact(_) if headless_exec_disabled() => {
            Err("exec-compact is disabled in headless/MCP mode (HYP_MCP_NO_EXEC=1)".into())
        }
        CommandMode::Rename(opts)
            if opts.verify.is_some() && !opts.dry_run && headless_exec_disabled() =>
        {
            Err("rename --verify is disabled in headless/MCP mode (HYP_MCP_NO_EXEC=1)".into())
        }
        _ => Ok(()),
    }
}

/// Output policy for in-process callers such as `hyperdrive-mcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EvalFormat {
    #[default]
    AgentToon,
    AgentJson,
    RawJson,
    Human,
}

struct EvalCtx<'a> {
    cwd: &'a Path,
    in_agent_env: bool,
    env_fmt: Option<toon_sigil::AgentFormat>,
    hyp_output: Option<toon_sigil::HypOutputPref>,
    default_human: bool,
    force_json: bool,
    raw_json: bool,
    headless: bool,
    is_tty: bool,
    skip_helper: bool,
    dedup_override: Option<session_dedup::DedupPolicy>,
}

fn eval_to_writer(
    prog: &str,
    raw: &[String],
    dest: &mut impl Write,
    shared_client: &mut Option<client::HelperClient>,
    ctx: EvalCtx<'_>,
) -> Result<i32, (i32, String)> {
    let _headless_guard = HeadlessEvalGuard::enter(ctx.headless);
    let mut tried_connect = ctx.skip_helper;
    if !matches!(prog, "hgrep" | "hfind")
        && let Some(plan) = compound::detect_compound(raw).map_err(|e| (2, e))?
    {
        return compound::run_compound_with_writer(
            prog,
            plan,
            dest,
            shared_client,
            &mut tried_connect,
            compound::CompoundRunCtx {
                cwd: ctx.cwd,
                in_agent_env: ctx.in_agent_env,
                env_fmt: ctx.env_fmt,
                hyp_output: ctx.hyp_output,
                default_human: ctx.default_human,
                force_json: ctx.force_json,
                raw_json: ctx.raw_json,
                headless: ctx.headless,
                is_tty: ctx.is_tty,
                dedup_override: ctx.dedup_override,
            },
        );
    }

    let (mut raw_args, flag_human, help_full) = take_output_flags(raw);
    let _ = take_debug_flag(&mut raw_args);
    let human = flag_human || ctx.default_human;
    let explicit_toon = take_toon_flag(&mut raw_args);
    let dedup = merge_dedup(take_dedup_flags(&mut raw_args), ctx.dedup_override);
    let mut mode = parse_args_for_prog_at(prog, &raw_args, ctx.cwd)
        .map_err(|e| (parse_error_code_for_prog(prog, &raw_args, &e), e))?;
    let err_code = if is_grep_invocation_for_prog(prog, &raw_args) {
        2
    } else {
        1
    };
    if ctx.headless {
        guard_headless_mode(&mode).map_err(|e| (err_code, e))?;
    }
    apply_hyp_output_pref(
        &mut mode,
        explicit_toon,
        human,
        ctx.in_agent_env,
        ctx.hyp_output,
    );
    if !human && !help_full && ctx.headless {
        if matches!(mode, CommandMode::Help | CommandMode::GrepHelp) {
            writeln!(dest, "{}", headless_help(prog)).map_err(|e| (err_code, e.to_string()))?;
            dest.flush().map_err(|e| (err_code, e.to_string()))?;
            return Ok(0);
        }
        if let Some(card) = headless_subcmd_help(&mode) {
            writeln!(dest, "{card}").map_err(|e| (err_code, e.to_string()))?;
            dest.flush().map_err(|e| (err_code, e.to_string()))?;
            return Ok(0);
        }
    }
    if !human && ctx.in_agent_env {
        if !help_full && matches!(mode, CommandMode::Help | CommandMode::GrepHelp) {
            writeln!(dest, "{}", agent_help(prog)).map_err(|e| (err_code, e.to_string()))?;
            dest.flush().map_err(|e| (err_code, e.to_string()))?;
            return Ok(0);
        }
        if !help_full
            && matches!(mode, CommandMode::PatchHelp)
            && let Some(card) = subcmd_usage("patch")
        {
            writeln!(dest, "{card}").map_err(|e| (err_code, e.to_string()))?;
            dest.flush().map_err(|e| (err_code, e.to_string()))?;
            return Ok(0);
        }
        apply_auto_agent_at(&mut mode, ctx.cwd);
    }
    apply_toon_format(
        &mut mode,
        explicit_toon,
        human,
        ctx.in_agent_env,
        ctx.env_fmt,
    );
    if !human && ctx.force_json {
        apply_json_override(&mut mode, ctx.raw_json);
    }

    let hint = savings::hint_for_mode(&mode);
    let mut out = savings::CountingWriter(dest, 0);
    let code = match run_mode_with_dedup(
        prog,
        mode,
        &mut out,
        ctx.is_tty,
        shared_client,
        &mut tried_connect,
        dedup,
    ) {
        Ok(c) => c,
        Err(e) if is_broken_pipe_msg(&e) => {
            debug_log::log_event("broken_pipe", &e, None);
            return Ok(0);
        }
        Err(e) => return Err((err_code, e)),
    };
    if let Some(h) = hint {
        savings::record_batch(&[h], out.1);
    }
    Ok(code)
}

/// Evaluates an `hd` / `hyp` command line (`argv` without program name) against `cwd` in-process,
/// capturing all output bytes without mutating process CWD or touching `stdout`/`stdin` directly.
pub fn eval_cli_query_with_client(
    prog: &str,
    argv: &[String],
    cwd: &Path,
    shared_client: &mut Option<client::HelperClient>,
    dedup_override: Option<session_dedup::DedupPolicy>,
    format: EvalFormat,
) -> Result<(i32, Vec<u8>), String> {
    eval_cli_query_inner(
        prog,
        argv,
        cwd,
        shared_client,
        dedup_override,
        format,
        false,
        false,
    )
}

/// Same as `eval_cli_query_with_client`, letting callers choose `is_tty` for interactive TTY tests.
/// When `shared_client` is `None`, skips daemon auto-spawn and runs local Tier-0 paths directly.
pub fn eval_cli_query_with_tty(
    prog: &str,
    argv: &[String],
    cwd: &Path,
    shared_client: &mut Option<client::HelperClient>,
    dedup_override: Option<session_dedup::DedupPolicy>,
    format: EvalFormat,
    is_tty: bool,
) -> Result<(i32, Vec<u8>), String> {
    let skip_helper = shared_client.is_none();
    eval_cli_query_inner(
        prog,
        argv,
        cwd,
        shared_client,
        dedup_override,
        format,
        is_tty,
        skip_helper,
    )
}

#[allow(clippy::too_many_arguments)]
fn eval_cli_query_inner(
    prog: &str,
    argv: &[String],
    cwd: &Path,
    shared_client: &mut Option<client::HelperClient>,
    dedup_override: Option<session_dedup::DedupPolicy>,
    format: EvalFormat,
    is_tty: bool,
    skip_helper: bool,
) -> Result<(i32, Vec<u8>), String> {
    let (in_agent_env, env_fmt, default_human, force_json, raw_json) = match format {
        EvalFormat::AgentToon => (
            true,
            Some(toon_sigil::AgentFormat::Toon),
            false,
            false,
            false,
        ),
        EvalFormat::AgentJson => (
            true,
            Some(toon_sigil::AgentFormat::Json),
            false,
            true,
            false,
        ),
        EvalFormat::RawJson => (
            false,
            Some(toon_sigil::AgentFormat::Json),
            false,
            true,
            true,
        ),
        EvalFormat::Human => (false, None, !is_tty, false, false),
    };
    let mut buf = Vec::with_capacity(4096);
    let code = eval_to_writer(
        prog,
        argv,
        &mut buf,
        shared_client,
        EvalCtx {
            cwd,
            in_agent_env,
            env_fmt,
            hyp_output: None,
            default_human,
            force_json,
            raw_json,
            headless: !is_tty,
            is_tty,
            skip_helper,
            dedup_override,
        },
    )
    .map_err(|(_, msg)| msg)?;
    Ok((code, buf))
}

fn run(prog: &str) -> Result<i32, (i32, String)> {
    let started = std::time::Instant::now();
    let mut raw: Vec<String> = env::args().skip(1).collect();
    let cli_debug = take_debug_flag(&mut raw);
    debug_log::init(prog, &raw, cli_debug);
    let stdout = io::stdout();
    let is_tty = stdout.is_terminal();
    let mut writer = BufWriter::with_capacity(64 * 1024, stdout.lock());
    let mut client = None;
    let res = eval_to_writer(
        prog,
        &raw,
        &mut writer,
        &mut client,
        EvalCtx {
            cwd: Path::new("."),
            in_agent_env: is_agent_env(),
            env_fmt: toon_sigil::env_agent_format(),
            hyp_output: toon_sigil::env_hyp_output(),
            default_human: false,
            force_json: false,
            raw_json: false,
            headless: false,
            is_tty,
            skip_helper: false,
            dedup_override: None,
        },
    );
    let flush_res = writer.flush();
    match (res, flush_res) {
        (Err((_, err)), _) if is_broken_pipe_msg(&err) => {
            debug_log::log_event(
                "broken_pipe",
                &err,
                Some(started.elapsed().as_micros() as u64),
            );
            Ok(0)
        }
        (Ok(_), Err(e)) if is_broken_pipe_err(&e) => {
            debug_log::log_event(
                "broken_pipe",
                &e.to_string(),
                Some(started.elapsed().as_micros() as u64),
            );
            Ok(0)
        }
        (Ok(code), Ok(())) => Ok(code),
        (Ok(_), Err(e)) => Err((1, e.to_string())),
        (Err((code, err)), _) => {
            debug_log::log_event(
                "cli_error",
                &err,
                Some(started.elapsed().as_micros() as u64),
            );
            Err((code, err))
        }
    }
}

fn mode_eligible_for_dedup(mode: &CommandMode) -> bool {
    match mode {
        CommandMode::Grep(o) => {
            o.agent
                && !o.json
                && !o.invert
                && !o.files_without_match
                && !o.quiet
                && o.output == grep::Output::Matches
        }
        CommandMode::Slice(o) => (o.agent || o.toon) && !o.json,
        CommandMode::Blast(o) => (o.agent || o.toon) && !o.json,
        CommandMode::Pack(o) => (o.agent || o.toon) && !o.json,
        CommandMode::Brief(o) => (o.agent || o.toon) && !o.json,
        _ => false,
    }
}

pub(crate) fn run_mode_with_dedup(
    prog: &str,
    mode: CommandMode,
    out: &mut impl Write,
    is_tty: bool,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
    dedup: session_dedup::DedupPolicy,
) -> Result<i32, String> {
    if session_dedup::is_active(dedup) && mode_eligible_for_dedup(&mode) {
        let mut buf = Vec::with_capacity(4096);
        let code =
            run_mode_with_client(prog, mode, &mut buf, is_tty, shared_client, tried_connect)?;
        let out_bytes = session_dedup::apply(dedup, buf);
        out.write_all(&out_bytes).map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;
        return Ok(code);
    }
    if let Some(edit_meta) = session_dedup::extract_edit_meta(&mode) {
        let mut buf = Vec::with_capacity(1024);
        let code =
            run_mode_with_client(prog, mode, &mut buf, is_tty, shared_client, tried_connect)?;
        out.write_all(&buf).map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;
        session_dedup::record_edits_from_command(&edit_meta, code, &buf);
        return Ok(code);
    }
    run_mode_with_client(prog, mode, out, is_tty, shared_client, tried_connect)
}

#[allow(dead_code)]
fn run_mode(
    prog: &str,
    mode: CommandMode,
    dedup: session_dedup::DedupPolicy,
) -> Result<i32, String> {
    let stdout = io::stdout();
    let is_tty = stdout.is_terminal();
    let hint = savings::hint_for_mode(&mode);
    let mut out = savings::CountingWriter(BufWriter::with_capacity(64 * 1024, stdout.lock()), 0);
    let mut client = None;
    let mut tried_connect = false;
    let code = run_mode_with_dedup(
        prog,
        mode,
        &mut out,
        is_tty,
        &mut client,
        &mut tried_connect,
        dedup,
    )?;
    if let Some(h) = hint {
        savings::record_batch(&[h], out.1);
    }
    Ok(code)
}

fn local_path_stats(p: &Path) -> Option<(u64, u64, u64)> {
    if let Ok(meta) = fs::metadata(p)
        && meta.is_file()
    {
        return Some((meta.len(), 1, 0));
    }
    grep::local_dir_stats(p)
}

fn local_sizes_reply(paths: &[PathBuf]) -> Value {
    let started = std::time::Instant::now();
    let all_files = !paths.is_empty() && paths.iter().all(|p| p.is_file());
    let folders: Vec<Value> = paths
        .iter()
        .map(|p| {
            let clean = client::strip_verbatim_prefix(p.clone())
                .to_string_lossy()
                .into_owned();
            match local_path_stats(p) {
                Some((bytes, files, dirs)) => json!({
                    "path": clean,
                    "bytes": bytes,
                    "files": files,
                    "folders": dirs,
                }),
                None => json!({
                    "path": clean,
                    "error": "unreadable",
                }),
            }
        })
        .collect();
    json!({
        "ok": true,
        "coverage": if all_files { "complete" } else { "partial" },
        "took_us": started.elapsed().as_micros() as u64,
        "folders": folders,
    })
}

fn fill_sizes_tier0_entries(paths: &[PathBuf], replies: &mut [Value], no_tier0: bool) {
    for reply in replies {
        let Some(arr) = reply.get_mut("folders").and_then(Value::as_array_mut) else {
            continue;
        };
        for item in arr {
            let Some(err) = item.get("error").and_then(Value::as_str) else {
                continue;
            };
            let raw = item["path"].as_str().unwrap_or("");
            let Some(p) = paths.iter().find(|p| p.to_string_lossy() == raw) else {
                continue;
            };
            if p.is_file()
                && let Some((bytes, files, dirs)) = local_path_stats(p)
            {
                *item = json!({
                    "path": raw,
                    "bytes": bytes,
                    "files": files,
                    "folders": dirs,
                });
                continue;
            }
            if no_tier0
                || !matches!(
                    err,
                    "outside_root" | "scope_not_indexed" | "scope_excluded" | "unknown_op"
                )
            {
                continue;
            }
            if let Some((bytes, files, dirs)) = grep::local_dir_stats(p) {
                *item = json!({
                    "path": raw,
                    "bytes": bytes,
                    "files": files,
                    "folders": dirs,
                });
            }
        }
    }
}

const DEFAULT_SIZES_TOP_SUBDIRS: usize = 10;

struct SizesRun<'a> {
    paths: &'a [PathBuf],
    json: bool,
    agent: bool,
    toon: bool,
    bytes: bool,
    explicit_summarize: bool,
    depth: Option<usize>,
    top: Option<usize>,
    no_wait: bool,
}

fn split_batched_sizes_reply(reply: &Value, primary_count: usize) -> (Value, Vec<Value>) {
    let folders = reply["folders"].as_array().cloned().unwrap_or_default();
    let split_at = primary_count.min(folders.len());
    let primary_folders = folders[..split_at].to_vec();
    let sub_folders = folders[split_at..].to_vec();
    let mut primary = reply.clone();
    primary["folders"] = primary_folders.into();
    (primary, sub_folders)
}

fn fetch_sizes_replies(
    paths: &[PathBuf],
    discovered: &skeleton_map::DiscoveredSubdirs,
    force_tier0: bool,
    no_tier0: bool,
    no_wait: bool,
    shared_client: &mut Option<client::HelperClient>,
) -> Result<(Vec<Value>, Vec<Value>), String> {
    let primary_count = paths.len();
    let mut all_paths = Vec::with_capacity(primary_count + discovered.paths.len());
    all_paths.extend_from_slice(paths);
    all_paths.extend_from_slice(&discovered.paths);

    let str_paths: Vec<String> = all_paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();

    if !force_tier0 && let Some(c) = shared_client.as_mut() {
        match c.request_waiting_for_base(
            json!({
                "op": "sizes",
                "paths": str_paths,
            }),
            !no_wait,
        ) {
            Ok(mut first) if first["ok"] == true => {
                fill_sizes_tier0_entries(&all_paths, std::slice::from_mut(&mut first), no_tier0);
                if discovered.paths.is_empty() {
                    return Ok((vec![first], Vec::new()));
                }
                let (primary, subs) = split_batched_sizes_reply(&first, primary_count);
                return Ok((vec![primary], subs));
            }
            Ok(first) if first["error"] == "mixed_roots" => {
                let mut primary_replies = Vec::with_capacity(primary_count);
                let mut sub_folders = Vec::new();
                for (idx, p) in paths.iter().enumerate() {
                    let mut group = vec![p.clone()];
                    if let Some(root_subs) = discovered.per_root.get(idx) {
                        group.extend(root_subs.iter().cloned());
                    }
                    let group_strs: Vec<String> = group
                        .iter()
                        .map(|g| g.to_string_lossy().into_owned())
                        .collect();
                    let mut rep = match c.request_waiting_for_base(
                        json!({"op": "sizes", "paths": group_strs}),
                        !no_wait,
                    ) {
                        Ok(r) if r["ok"] == true => r,
                        Ok(_) | Err(_) if !no_tier0 => local_sizes_reply(&group),
                        Ok(r) => {
                            return Err(r["error"].as_str().unwrap_or("sizes failed").to_owned());
                        }
                        Err(e) => return Err(e),
                    };
                    fill_sizes_tier0_entries(&group, std::slice::from_mut(&mut rep), no_tier0);
                    if group.len() == 1 {
                        primary_replies.push(rep);
                    } else {
                        let (primary, subs) = split_batched_sizes_reply(&rep, 1);
                        primary_replies.push(primary);
                        sub_folders.extend(subs);
                    }
                }
                return Ok((primary_replies, sub_folders));
            }
            Ok(first) => {
                if !no_tier0 {
                    if debug_log::is_enabled() {
                        let code = first["error"].as_str().unwrap_or("sizes_error");
                        debug_log::log_event(
                            "tier0_fallback",
                            &format!("sizes helper rejected ({code}); walking locally"),
                            None,
                        );
                    }
                    let raw = local_sizes_reply(&all_paths);
                    if discovered.paths.is_empty() {
                        return Ok((vec![raw], Vec::new()));
                    }
                    let (primary, subs) = split_batched_sizes_reply(&raw, primary_count);
                    return Ok((vec![primary], subs));
                }
                let code = first["error"].as_str().unwrap_or("sizes failed");
                debug_log::log_event("helper_error", &format!("sizes: {code}"), None);
                return Err(code.to_owned());
            }
            Err(e) => {
                if !no_tier0 {
                    if debug_log::is_enabled() {
                        debug_log::log_event(
                            "tier0_fallback",
                            &format!("sizes helper error ({e}); walking locally"),
                            None,
                        );
                    }
                    let raw = local_sizes_reply(&all_paths);
                    if discovered.paths.is_empty() {
                        return Ok((vec![raw], Vec::new()));
                    }
                    let (primary, subs) = split_batched_sizes_reply(&raw, primary_count);
                    return Ok((vec![primary], subs));
                }
                debug_log::log_event("helper_error", &format!("sizes: {e}"), None);
                return Err(e);
            }
        }
    }

    if !no_tier0 {
        if !force_tier0 && debug_log::is_enabled() {
            debug_log::log_event(
                "tier0_fallback",
                "sizes helper unavailable; walking locally",
                None,
            );
        }
        let raw = local_sizes_reply(&all_paths);
        if discovered.paths.is_empty() {
            return Ok((vec![raw], Vec::new()));
        }
        let (primary, subs) = split_batched_sizes_reply(&raw, primary_count);
        return Ok((vec![primary], subs));
    }
    Err("helper unavailable for sizes".into())
}

fn run_sizes_with_client(
    prog: &str,
    run: SizesRun<'_>,
    out: &mut impl Write,
    is_tty: bool,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    let started = std::time::Instant::now();
    let SizesRun {
        paths,
        json,
        agent,
        toon,
        bytes,
        explicit_summarize,
        depth,
        top,
        no_wait,
    } = run;
    let all_regular_files = !paths.is_empty() && paths.iter().all(|p| p.is_file());
    let force_tier0 =
        all_regular_files || env::var_os("HYPERDRIVE_TIER0").is_some_and(|v| v == "1");
    let no_tier0 =
        !all_regular_files && env::var_os("HYPERDRIVE_NO_TIER0").is_some_and(|v| v == "1");
    if !force_tier0 && shared_client.is_none() && !*tried_connect {
        *tried_connect = true;
        match client::HelperClient::connect_or_spawn() {
            Ok(c) => *shared_client = Some(c),
            Err(e) if no_tier0 => return Err(e),
            Err(_) => {}
        }
    }

    let want_subdirs = !all_regular_files
        && (depth.is_some() || (agent && !explicit_summarize && paths.len() <= 6));
    let discovered = if want_subdirs {
        let target_depth = depth.unwrap_or(if paths.len() == 1 { 2 } else { 1 });
        skeleton_map::discover_size_subdirs(paths, target_depth, depth.is_some())
    } else {
        skeleton_map::DiscoveredSubdirs::default()
    };

    let (replies, sub_folders) = fetch_sizes_replies(
        paths,
        &discovered,
        force_tier0,
        no_tier0,
        no_wait,
        shared_client,
    )?;

    let breakdown = if !sub_folders.is_empty() {
        let mut ok_subs: Vec<Value> = sub_folders
            .into_iter()
            .filter(|f| f.get("error").is_none())
            .collect();
        if ok_subs.is_empty() {
            None
        } else {
            ok_subs.sort_by(|a, b| {
                b["bytes"]
                    .as_u64()
                    .unwrap_or(0)
                    .cmp(&a["bytes"].as_u64().unwrap_or(0))
                    .then_with(|| {
                        b["files"]
                            .as_u64()
                            .unwrap_or(0)
                            .cmp(&a["files"].as_u64().unwrap_or(0))
                    })
                    .then_with(|| {
                        a["path"]
                            .as_str()
                            .unwrap_or("")
                            .cmp(b["path"].as_str().unwrap_or(""))
                    })
            });
            let total_subdirs = discovered.total_discovered.max(ok_subs.len());
            ok_subs.truncate(top.unwrap_or(DEFAULT_SIZES_TOP_SUBDIRS));
            Some(format::SizesSubdirBreakdown {
                depth: discovered.effective_depth,
                total_subdirs,
                folders: ok_subs,
            })
        }
    } else {
        None
    };

    if agent && toon && !json {
        let payload = format::agent_sizes_payload_with_subdirs(&replies, bytes, breakdown.as_ref());
        toon_sigil::write_toon_sizes(&mut *out, &payload).map_err(|e| e.to_string())?;
    } else if agent {
        format::write_agent_sizes_with_subdirs(&mut *out, &replies, bytes, breakdown.as_ref())
            .map_err(|e| e.to_string())?;
    } else if bytes && !json {
        let failed =
            format::write_sizes_bytes_with_subdirs(&mut *out, &replies, prog, breakdown.as_ref())
                .map_err(|e| e.to_string())?;
        if failed {
            return Ok(1);
        }
    } else {
        format::write_sizes_output_with_subdirs(&mut *out, &replies, json, breakdown.as_ref())
            .map_err(|e| e.to_string())?;
        if is_tty && !json && !agent && !toon && !bytes {
            let footer = format::format_sizes_tty_footer(
                &replies,
                breakdown.as_ref(),
                started.elapsed().as_micros() as u64,
            );
            format::write_tty_footer(&mut *out, &footer, format::tty_color_enabled(false))
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(0)
}

pub(crate) fn run_mode_with_client(
    prog: &str,
    mode: CommandMode,
    out: &mut impl Write,
    is_tty: bool,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    match mode {
        CommandMode::Help => {
            writeln!(out, "{}", help_text(prog)).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::Version => {
            let ver = env!("CARGO_PKG_VERSION");
            let sha = option_env!("HYP_GIT_SHA").unwrap_or("unknown");
            let date = option_env!("HYP_BUILD_DATE").unwrap_or("unknown");
            writeln!(out, "{prog} {ver} ({sha}, {date})").map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::Doctor => {
            let (report, healthy) = client::doctor_report(prog);
            writeln!(out, "{report}").map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(if healthy { 0 } else { 1 });
        }
        CommandMode::DebugMode { action, json } => {
            return debug_log::run_debug_mode(action, json, out);
        }
        CommandMode::DebugLog(opts) => {
            return debug_log::run_debug_log(&opts, out);
        }
        CommandMode::GrepHelp => {
            writeln!(out, "{}", grep::grep_help_text(prog)).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::SetupHelp => {
            writeln!(out, "{}", setup::setup_help_text(prog)).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::RevertHelp => {
            writeln!(out, "{}", setup::revert_help_text(prog)).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::MapHelp => {
            writeln!(out, "{}", skeleton_map::map_help_text(prog)).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::BlastHelp => {
            writeln!(out, "{}", blast::blast_help_text(prog)).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::PatchHelp => {
            writeln!(out, "{}", patch_check::patch_help_text(prog)).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::PackHelp => {
            writeln!(out, "{}", pack::pack_help_text(prog)).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::SliceHelp => {
            writeln!(out, "{}", slice::slice_help_text(prog)).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::Dedup(args) => {
            let code = session_dedup::run_dedup_cli(&args, out)?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(code);
        }
        CommandMode::SavingsHelp => {
            writeln!(out, "{}", savings::SAVINGS_HELP).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::ClaudeHookHelp => {
            writeln!(out, "{}", claude_hook::CLAUDE_HOOK_HELP).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::ClaudeHook(opts) => {
            return claude_hook::run_claude_hook(opts, out);
        }
        CommandMode::ExecCompact(exec_args) => {
            let code = post_compact::run_exec_compact_cli(&exec_args, out, &mut io::stderr());
            out.flush().map_err(|e| e.to_string())?;
            return Ok(code);
        }
        CommandMode::TraceHelp => {
            writeln!(out, "{}", trace_diag::trace_help_text(prog)).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::ImpactHelp => {
            writeln!(out, "{}", impact::impact_help_text(prog)).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::RunHelp => {
            writeln!(out, "{}", run_compress::run_help_text(prog)).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::BriefHelp => {
            writeln!(out, "{}", brief::brief_help_text(prog)).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::RenameHelp => {
            writeln!(out, "{}", rename::rename_help_text(prog)).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::SubcmdUsage(usage) => {
            writeln!(out, "{usage}").map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            return Ok(0);
        }
        CommandMode::Setup(opts) => {
            out.flush().map_err(|e| e.to_string())?;
            return setup::run_setup(prog, &opts);
        }
        CommandMode::Revert(opts) => {
            out.flush().map_err(|e| e.to_string())?;
            return setup::run_revert(prog, &opts);
        }
        CommandMode::Map(opts) => {
            return skeleton_map::run_map_with_client(
                prog,
                opts,
                out,
                shared_client,
                tried_connect,
            );
        }
        CommandMode::Blast(opts) => {
            return blast::run_blast_with_client(
                prog,
                opts,
                out,
                is_tty,
                shared_client,
                tried_connect,
            );
        }
        CommandMode::Patch(opts) => {
            return patch_check::run_patch_with_client(
                prog,
                opts,
                out,
                shared_client,
                tried_connect,
            );
        }
        CommandMode::Pack(opts) => {
            return pack::run_pack_with_client(opts, out, shared_client, tried_connect);
        }
        CommandMode::Slice(opts) => {
            return slice::run_slice_with_client(prog, opts, out, shared_client, tried_connect);
        }
        CommandMode::Savings(opts) => {
            return savings::run_savings(opts, out);
        }
        CommandMode::Trace(opts) => {
            return trace_diag::run_trace_with_client(
                prog,
                opts,
                out,
                shared_client,
                tried_connect,
            );
        }
        CommandMode::Impact(opts) => {
            return impact::run_impact_with_client(prog, opts, out, shared_client, tried_connect);
        }
        CommandMode::Run(opts) => {
            return run_compress::run_compress_with_client(
                prog,
                opts,
                out,
                shared_client,
                tried_connect,
            );
        }
        CommandMode::Brief(opts) => {
            return brief::run_brief_with_client(prog, opts, out, shared_client, tried_connect);
        }
        CommandMode::Rename(opts) => {
            return rename::run_rename_with_client(opts, out, shared_client, tried_connect);
        }
        CommandMode::Sizes {
            paths,
            json,
            agent,
            auto_agent: _,
            toon,
            bytes,
            explicit_human_units: _,
            explicit_summarize,
            depth,
            top,
            explicit_paths: _,
            no_wait,
        } => {
            return run_sizes_with_client(
                prog,
                SizesRun {
                    paths: &paths,
                    json,
                    agent,
                    toon,
                    bytes,
                    explicit_summarize,
                    depth,
                    top,
                    no_wait,
                },
                out,
                is_tty,
                shared_client,
                tried_connect,
            );
        }
        CommandMode::Grep(opts) => {
            return grep::run_grep_with_client(
                prog,
                opts,
                out,
                is_tty,
                shared_client,
                tried_connect,
            );
        }
        CommandMode::Find(opts) => {
            return run_find_with_client(prog, opts, out, is_tty, shared_client, tried_connect);
        }
        CommandMode::Recent(opts) => {
            return run_recent_with_client(opts, out, is_tty, shared_client, tried_connect);
        }
        _ => {}
    }

    let client = match shared_client {
        Some(c) => c,
        None => {
            let c = client::HelperClient::connect_or_spawn()?;
            *shared_client = Some(c);
            shared_client.as_mut().unwrap()
        }
    };

    match mode {
        CommandMode::Help
        | CommandMode::Version
        | CommandMode::Doctor
        | CommandMode::DebugMode { .. }
        | CommandMode::DebugLog(_)
        | CommandMode::GrepHelp
        | CommandMode::SetupHelp
        | CommandMode::RevertHelp
        | CommandMode::MapHelp
        | CommandMode::BlastHelp
        | CommandMode::PatchHelp
        | CommandMode::RenameHelp
        | CommandMode::PackHelp
        | CommandMode::SliceHelp
        | CommandMode::Dedup(_)
        | CommandMode::SavingsHelp
        | CommandMode::ClaudeHookHelp
        | CommandMode::ClaudeHook(_)
        | CommandMode::ExecCompact(_)
        | CommandMode::TraceHelp
        | CommandMode::ImpactHelp
        | CommandMode::RunHelp
        | CommandMode::BriefHelp
        | CommandMode::SubcmdUsage(_)
        | CommandMode::Setup(_)
        | CommandMode::Revert(_)
        | CommandMode::Map(_)
        | CommandMode::Blast(_)
        | CommandMode::Patch(_)
        | CommandMode::Rename(_)
        | CommandMode::Pack(_)
        | CommandMode::Slice(_)
        | CommandMode::Savings(_)
        | CommandMode::Trace(_)
        | CommandMode::Impact(_)
        | CommandMode::Run(_)
        | CommandMode::Brief(_)
        | CommandMode::Sizes { .. }
        | CommandMode::Grep(_)
        | CommandMode::Find(_)
        | CommandMode::Recent(_) => {
            unreachable!()
        }
        CommandMode::Info { json, agent, toon } => {
            let reply = client.request(json!({"op": "info"}))?;
            if reply["ok"] != true {
                let msg = reply["message"].as_str().unwrap_or("info failed");
                debug_log::log_event("helper_error", &format!("info: {msg}"), None);
                return Err(msg.into());
            }
            if debug_log::is_enabled()
                && let Some(st) = reply
                    .get("grep_index")
                    .and_then(|g| g.get("status"))
                    .and_then(Value::as_str)
                    .or_else(|| reply.get("trigram_status").and_then(Value::as_str))
                && matches!(st, "failed" | "unbuilt")
            {
                debug_log::log_event(
                    "hdtri_unbuilt_or_failed",
                    &format!("info: hdtri status={st}"),
                    None,
                );
            }
            if agent && toon && !json {
                let payload = format::agent_info_payload(&reply);
                toon_sigil::write_toon_info(&mut *out, &payload).map_err(|e| e.to_string())?;
            } else if agent {
                format::write_agent_info(&mut *out, &reply).map_err(|e| e.to_string())?;
            } else if json {
                serde_json::to_writer(&mut *out, &reply).map_err(|e| e.to_string())?;
                out.write_all(b"\n").map_err(|e| e.to_string())?;
                out.flush().map_err(|e| e.to_string())?;
            } else {
                writeln!(
                    out,
                    "Hyperdrive Helper (pid {})",
                    reply["pid"].as_u64().unwrap_or(0)
                )
                .map_err(|e| e.to_string())?;
                writeln!(
                    out,
                    "  Primary root : {}",
                    reply["root"].as_str().unwrap_or("-")
                )
                .map_err(|e| e.to_string())?;
                writeln!(
                    out,
                    "  Coverage     : {}{}",
                    reply["coverage"].as_str().unwrap_or("-"),
                    match reply["coverage_reason"].as_str() {
                        Some(r) if !r.is_empty() => format!(" ({r})"),
                        _ => String::new(),
                    }
                )
                .map_err(|e| e.to_string())?;
                writeln!(
                    out,
                    "  Entries      : {}",
                    reply["entries"].as_u64().unwrap_or(0)
                )
                .map_err(|e| e.to_string())?;
                if let Some(backend) = reply["backend"].as_str() {
                    writeln!(out, "  Backend      : {backend}").map_err(|e| e.to_string())?;
                }
                if let Some(startup) = reply["startup_mode"].as_str() {
                    writeln!(out, "  Startup mode : {startup}").map_err(|e| e.to_string())?;
                }
                if let Some(rss) = reply["rss_bytes"].as_u64() {
                    writeln!(out, "  Memory RSS   : {}", format::format_bytes(rss))
                        .map_err(|e| e.to_string())?;
                }
                writeln!(
                    out,
                    "  Hidden index : {}",
                    reply["hidden_coverage"].as_str().unwrap_or("off")
                )
                .map_err(|e| e.to_string())?;
                writeln!(
                    out,
                    "  Searches     : {} (uptime {}s)",
                    reply["searches_total"].as_u64().unwrap_or(0),
                    reply["uptime_ms"].as_u64().unwrap_or(0) / 1000
                )
                .map_err(|e| e.to_string())?;
                if is_tty {
                    let roi = savings::load_ledger();
                    if roi[0] > 0 {
                        writeln!(out, "  ROI          : {}", savings::format_roi_line(&roi))
                            .map_err(|e| e.to_string())?;
                    }
                }
                out.flush().map_err(|e| e.to_string())?;
            }
        }
        CommandMode::RootList { json } => {
            let reply = client.request(json!({"op": "roots"}))?;
            if reply["ok"] != true {
                return Err(reply["message"].as_str().unwrap_or("roots failed").into());
            }
            if json {
                serde_json::to_writer(&mut *out, &reply).map_err(|e| e.to_string())?;
                out.write_all(b"\n").map_err(|e| e.to_string())?;
            } else if let Some(roots) = reply["roots"].as_array() {
                for r in roots {
                    let mark = if r["primary"] == true { "*" } else { " " };
                    writeln!(
                        out,
                        "{mark} {:<28}  cov={:<11}  entries={:<10}  hidden={}",
                        r["root"].as_str().unwrap_or("-"),
                        r["coverage"].as_str().unwrap_or("-"),
                        r["entries"].as_u64().unwrap_or(0),
                        r["hidden_coverage"].as_str().unwrap_or("off"),
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
            out.flush().map_err(|e| e.to_string())?;
        }
        CommandMode::RootAdd { path, json } => {
            let reply = client.request(json!({
                "op": "add_root",
                "path": path.to_string_lossy(),
            }))?;
            if reply["ok"] != true {
                return Err(reply["error"]
                    .as_str()
                    .unwrap_or("add_root failed")
                    .to_owned());
            }
            if json {
                serde_json::to_writer(&mut *out, &reply).map_err(|e| e.to_string())?;
                out.write_all(b"\n").map_err(|e| e.to_string())?;
            } else {
                writeln!(out, "{}", root_add_line(&reply)).map_err(|e| e.to_string())?;
            }
            out.flush().map_err(|e| e.to_string())?;
        }
        CommandMode::RootRemove { path, json } => {
            let reply = client.request(json!({
                "op": "remove_root",
                "path": path.to_string_lossy(),
            }))?;
            if reply["ok"] != true {
                return Err(reply["error"]
                    .as_str()
                    .unwrap_or("remove_root failed")
                    .to_owned());
            }
            if json {
                serde_json::to_writer(&mut *out, &reply).map_err(|e| e.to_string())?;
                out.write_all(b"\n").map_err(|e| e.to_string())?;
            } else {
                writeln!(out, "{}", root_remove_line(&reply)).map_err(|e| e.to_string())?;
            }
            out.flush().map_err(|e| e.to_string())?;
        }
        CommandMode::RootContent {
            action,
            root,
            json,
            no_wait,
        } => {
            let mut req = json!({
                "op": "grep_index",
                "action": action,
                "wait": !no_wait && matches!(action, "on" | "rebuild"),
            });
            if let Some(ref r) = root {
                req["root"] = r.to_string_lossy().into_owned().into();
            }
            let mut reply = client.request_waiting_for_base(req.clone(), !no_wait)?;
            if reply["ok"] != true
                && reply["error"].as_str() == Some("unknown_root")
                && matches!(action, "on" | "rebuild")
                && let Some(ref r) = root
            {
                let add_req = json!({
                    "op": "add_root",
                    "path": r.to_string_lossy(),
                });
                if let Ok(add_rep) = client.request(add_req)
                    && add_rep["ok"] == true
                {
                    if !no_wait {
                        let _ = client.request_waiting_for_base(
                            json!({
                                "op": "grep",
                                "format": "agent",
                                "pattern": "a",
                                "scope": r.to_string_lossy(),
                                "max_files": 1,
                            }),
                            true,
                        );
                    }
                    reply = client.request_waiting_for_base(req, !no_wait)?;
                }
            }
            if reply["ok"] != true {
                let msg = reply["message"]
                    .as_str()
                    .or_else(|| reply["error"].as_str())
                    .unwrap_or("grep_index failed");
                debug_log::log_event(
                    "helper_error",
                    &format!("grep_index({action}): {msg}"),
                    None,
                );
                return Err(msg.to_owned());
            }
            if debug_log::is_enabled()
                && let Some(st) = reply["status"].as_str()
                && matches!(st, "failed" | "unbuilt")
            {
                let detail = reply["error"].as_str().unwrap_or("");
                debug_log::log_event(
                    "hdtri_unbuilt_or_failed",
                    &format!("grep_index({action}): status={st} error={detail}"),
                    None,
                );
            }
            if json {
                serde_json::to_writer(&mut *out, &reply).map_err(|e| e.to_string())?;
                out.write_all(b"\n").map_err(|e| e.to_string())?;
            } else {
                writeln!(
                    out,
                    "content index {}: status={} enabled={} docs={} (indexed={}, skipped={}, cred={}) trigrams={} size={} dirty={}+{}",
                    reply["root"].as_str().unwrap_or("-"),
                    reply["status"].as_str().unwrap_or("-"),
                    reply["enabled"].as_bool().unwrap_or(false),
                    reply["doc_count"].as_u64().unwrap_or(0),
                    reply["indexed_docs"].as_u64().unwrap_or(0),
                    reply["skipped_docs"].as_u64().unwrap_or(0),
                    reply["credential_docs"].as_u64().unwrap_or(0),
                    reply["trigram_count"].as_u64().unwrap_or(0),
                    format::format_bytes(reply["file_bytes"].as_u64().unwrap_or(0)),
                    reply["dirty_docs"].as_u64().unwrap_or(0),
                    reply["dirty_paths"].as_u64().unwrap_or(0),
                )
                .map_err(|e| e.to_string())?;
            }
            out.flush().map_err(|e| e.to_string())?;
        }
    }

    Ok(0)
}

fn stamp_toon_auto_grep(raw: &[u8]) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(raw) else {
        return raw.to_vec();
    };
    let Some(nl) = text.find('\n') else {
        return raw.to_vec();
    };
    let first = &text[..nl];
    if !first.starts_with("# ")
        || first
            .split_whitespace()
            .any(|t| t.starts_with("auto_grep="))
    {
        return raw.to_vec();
    }
    let mut out = String::with_capacity(text.len() + 12);
    out.push_str(first);
    out.push_str(" auto_grep=1");
    out.push_str(&text[nl..]);
    out.into_bytes()
}

fn stamp_json_auto_grep(raw: &[u8]) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(raw) else {
        return raw.to_vec();
    };
    if let Ok(mut v) = serde_json::from_str::<Value>(text.trim())
        && let Some(obj) = v.as_object_mut()
    {
        obj.insert("auto_grep".into(), 1.into());
        if let Ok(mut s) = serde_json::to_string(&v) {
            s.push('\n');
            return s.into_bytes();
        }
    }
    raw.to_vec()
}

fn grep_buf_has_rescue_payload(raw: &[u8], toon: bool) -> bool {
    let Ok(text) = std::str::from_utf8(raw) else {
        return false;
    };
    if toon {
        let first = text.lines().next().unwrap_or("");
        text.contains("\n# hidden:")
            || first.split_whitespace().any(|t| {
                t.starts_with("hidden=shown(")
                    || t.starts_with("hidden_matches=")
                    || t.starts_with("ci_matches=")
                    || t.starts_with("rescued=")
            })
    } else if let Ok(v) = serde_json::from_str::<Value>(text.trim()) {
        v.get("hidden_files")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
            || v.get("hidden_matches").and_then(Value::as_u64).unwrap_or(0) > 0
            || v.get("ci_matches").and_then(Value::as_u64).unwrap_or(0) > 0
            || v.get("rescued").is_some()
    } else {
        false
    }
}

fn grep_buf_is_verified_zero(raw: &[u8], toon: bool) -> bool {
    let Ok(text) = std::str::from_utf8(raw) else {
        return false;
    };
    if toon {
        text.lines()
            .next()
            .is_some_and(|first| first.split_whitespace().any(|t| t == "verified_zero"))
    } else {
        serde_json::from_str::<Value>(text.trim())
            .ok()
            .is_some_and(|v| v.get("verified_zero").and_then(Value::as_bool) == Some(true))
    }
}

fn execute_find_or_recent_single(
    opts: &SearchOpts,
    is_recent: bool,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<(Value, bool), String> {
    let force_tier0 = env::var_os("HYPERDRIVE_TIER0").is_some_and(|v| v == "1");
    let no_tier0 = env::var_os("HYPERDRIVE_NO_TIER0").is_some_and(|v| v == "1");
    let fallback_scope = opts
        .scope
        .clone()
        .or_else(|| opts.cwd.clone())
        .unwrap_or_else(|| PathBuf::from("."));

    if force_tier0 && !no_tier0 && fallback_scope.is_dir() {
        let rep = multi_scope::tier0_find_reply(opts, &fallback_scope, is_recent)?;
        let need_hidden = opts.hidden || path_contains_dot_component(&fallback_scope);
        return Ok((rep, need_hidden));
    }

    let (req, need_hidden) = build_find_or_recent_request(opts, is_recent)?;
    let client_res = if let Some(c) = shared_client.as_mut() {
        Ok(c)
    } else if !*tried_connect {
        *tried_connect = true;
        match client::HelperClient::connect_or_spawn() {
            Ok(c) => {
                *shared_client = Some(c);
                Ok(shared_client.as_mut().unwrap())
            }
            Err(e) => Err(e),
        }
    } else {
        Err("helper unavailable".into())
    };

    let client = match client_res {
        Ok(c) => c,
        Err(e) => {
            if !no_tier0 && opts.is_files && fallback_scope.is_dir() {
                if debug_log::is_enabled() {
                    debug_log::log_event(
                        "tier0_fallback",
                        &format!(
                            "files/find helper unavailable ({e}); walking {}",
                            fallback_scope.display()
                        ),
                        None,
                    );
                }
                let rep = multi_scope::tier0_find_reply(opts, &fallback_scope, is_recent)?;
                return Ok((rep, need_hidden));
            }
            debug_log::log_event("helper_error", &format!("find/recent connect: {e}"), None);
            return Err(e);
        }
    };

    if need_hidden {
        client.ensure_hidden_ready(None)?;
    }
    let reply = client.request_waiting_for_base(req, !opts.no_wait)?;
    if reply["ok"] == true {
        return Ok((reply, need_hidden));
    }
    let err_code = reply["error"].as_str().unwrap_or(if is_recent {
        "recent failed"
    } else {
        "find failed"
    });
    if !no_tier0
        && opts.is_files
        && fallback_scope.is_dir()
        && matches!(
            err_code,
            "invalid_scope"
                | "outside_root"
                | "scope_not_indexed"
                | "scope_excluded"
                | "unknown_op"
        )
    {
        if debug_log::is_enabled() {
            debug_log::log_event(
                "tier0_fallback",
                &format!(
                    "files/find helper rejected ({err_code}); walking {}",
                    fallback_scope.display()
                ),
                None,
            );
        }
        let rep = multi_scope::tier0_find_reply(opts, &fallback_scope, is_recent)?;
        return Ok((rep, need_hidden));
    }
    debug_log::log_event(
        "helper_error",
        &format!("find/recent reply: {err_code}"),
        None,
    );
    Err(err_code.to_owned())
}

fn execute_find_or_recent(
    opts: &SearchOpts,
    is_recent: bool,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<(Value, Option<PathBuf>, bool), String> {
    let scopes = opts.all_scopes();
    if scopes.len() <= 1 {
        let (reply, need_hidden) =
            execute_find_or_recent_single(opts, is_recent, shared_client, tried_connect)?;
        return Ok((reply, opts.scope.clone(), need_hidden));
    }
    let limit = opts.limit.unwrap_or(DEFAULT_LIMIT);
    let offset = opts.offset.unwrap_or(0);
    let per_scope_limit = limit.saturating_add(offset).min(MAX_LIMIT);
    let mut replies = Vec::with_capacity(scopes.len());
    let mut any_hidden = false;
    for sc in &scopes {
        let mut sub = opts.clone();
        sub.scope = Some(sc.clone());
        sub.extra_scopes.clear();
        sub.limit = Some(per_scope_limit);
        sub.offset = None;
        let (rep, need_h) =
            execute_find_or_recent_single(&sub, is_recent, shared_client, tried_connect)?;
        any_hidden |= need_h;
        replies.push(rep);
    }
    let common_base = multi_scope::common_dir_for_scopes(&scopes);
    let merged = multi_scope::merge_find_or_recent_replies(
        &scopes,
        replies,
        is_recent,
        limit as usize,
        offset as usize,
    );
    Ok((merged, Some(common_base), any_hidden))
}

fn run_recent_with_client(
    opts: SearchOpts,
    out: &mut impl Write,
    is_tty: bool,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    let started = std::time::Instant::now();
    let (reply, display_scope, _) =
        execute_find_or_recent(&opts, true, shared_client, tried_connect)?;
    if opts.agent {
        let scope = display_scope.as_deref().and_then(|p| p.to_str());
        if opts.toon {
            let payload = format::agent_recent_payload(&reply, scope, format::now_unix());
            toon_sigil::write_toon_recent(&mut *out, &payload).map_err(|e| e.to_string())?;
        } else {
            format::write_agent_recent(&mut *out, &reply, scope).map_err(|e| e.to_string())?;
        }
    } else {
        format::write_recent_output(&mut *out, &reply, opts.json).map_err(|e| e.to_string())?;
        if is_tty && !opts.json && !opts.agent && !opts.toon && !opts.dmenu && !opts.print0 {
            let shown_hits = reply["hits"].as_array().map_or(0, Vec::len) as u64;
            let shown_deleted = reply["deleted"].as_array().map_or(0, Vec::len) as u64;
            let summary = format::find_result_summary(&reply, shown_hits, shown_deleted);
            let searched = reply["searched"].as_u64();
            let took_us = reply["took_us"]
                .as_u64()
                .filter(|&us| us > 0)
                .unwrap_or_else(|| started.elapsed().as_micros() as u64);
            let footer = format::format_tty_footer(
                summary,
                searched,
                format::SearchedUnit::Entries,
                took_us,
            );
            format::write_tty_footer(&mut *out, &footer, format::tty_color_enabled(false))
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(0)
}

fn run_find_with_client(
    prog: &str,
    opts: SearchOpts,
    out: &mut impl Write,
    is_tty: bool,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    let started = std::time::Instant::now();
    let (mut reply, display_scope, need_hidden) =
        execute_find_or_recent(&opts, false, shared_client, tried_connect)?;

    let mut find_hits_empty = reply["hits"].as_array().is_none_or(Vec::is_empty);

    // Leading-dot 0-hit Find in auto-agent mode retries once with `show_hidden: true`.
    if find_hits_empty
        && opts.auto_agent
        && opts.agent
        && !need_hidden
        && opts.positionals.iter().any(|p| p.starts_with('.'))
    {
        let mut hidden_opts = opts.clone();
        hidden_opts.hidden = true;
        if let Ok((h_reply, _, _)) =
            execute_find_or_recent(&hidden_opts, false, shared_client, tried_connect)
        {
            find_hits_empty = h_reply["hits"].as_array().is_none_or(Vec::is_empty);
            if !find_hits_empty {
                reply = h_reply;
            }
        }
    }

    // Bounded Find=0 -> Content/Symbol `g` escalation over the open helper socket (`< 2 ms`).
    if find_hits_empty
        && !opts.is_files
        && !opts.pure_find
        && opts.auto_agent
        && opts.agent
        && !opts.print0
        && !opts.dmenu
        && !opts.long
        && !has_find_only_filters(&opts)
        && opts.positionals.len() == 1
        && looks_like_code_symbol(&opts.positionals[0])
    {
        let pattern = opts.positionals[0].clone();
        let fallback_cwd = opts.cwd.as_deref().unwrap_or_else(|| Path::new("."));
        let grep_opts = build_grep_opts_from_find(&opts, pattern, fallback_cwd, true);
        let mut grep_buf = Vec::with_capacity(2048);
        if let Ok(grep_code) = grep::run_grep_with_client(
            prog,
            grep_opts,
            &mut grep_buf,
            is_tty,
            shared_client,
            tried_connect,
        ) {
            let has_rescue = grep_buf_has_rescue_payload(&grep_buf, opts.toon);
            if grep_code == 0 || has_rescue {
                let stamped = if opts.toon {
                    stamp_toon_auto_grep(&grep_buf)
                } else {
                    stamp_json_auto_grep(&grep_buf)
                };
                out.write_all(&stamped).map_err(|e| e.to_string())?;
                out.flush().map_err(|e| e.to_string())?;
                return Ok(0);
            }
            let scope = display_scope.as_deref().and_then(|p| p.to_str());
            let mut payload = format::agent_find_payload(&reply, scope, format::now_unix());
            if let Some(obj) = payload.as_object_mut() {
                if grep_buf_is_verified_zero(&grep_buf, opts.toon) {
                    obj.insert("verified_zero".into(), "find+content".into());
                } else {
                    obj.insert("auto_grep".into(), 0.into());
                }
            }
            if opts.toon {
                toon_sigil::write_toon_find(&mut *out, &payload).map_err(|e| e.to_string())?;
            } else {
                serde_json::to_writer(&mut *out, &payload).map_err(|e| e.to_string())?;
                out.write_all(b"\n").map_err(|e| e.to_string())?;
                out.flush().map_err(|e| e.to_string())?;
            }
            return Ok(0);
        }
    }

    if opts.agent {
        let scope = display_scope.as_deref().and_then(|p| p.to_str());
        if opts.toon {
            let payload = format::agent_find_payload(&reply, scope, format::now_unix());
            toon_sigil::write_toon_find(&mut *out, &payload).map_err(|e| e.to_string())?;
        } else {
            format::write_agent_find(&mut *out, &reply, scope).map_err(|e| e.to_string())?;
        }
    } else {
        format::write_find_output(
            &mut *out,
            &reply,
            opts.json,
            opts.dmenu,
            opts.print0,
            opts.long,
        )
        .map_err(|e| e.to_string())?;
        if is_tty && !opts.json && !opts.agent && !opts.toon && !opts.dmenu && !opts.print0 {
            let shown_hits = reply["hits"].as_array().map_or(0, Vec::len) as u64;
            let summary = format::find_result_summary(&reply, shown_hits, 0);
            let unit = match opts.kind {
                Some("file") => format::SearchedUnit::Files,
                Some("dir") => format::SearchedUnit::Folders,
                _ => format::SearchedUnit::Entries,
            };
            let searched = reply["searched"].as_u64();
            let took_us = reply["took_us"]
                .as_u64()
                .filter(|&us| us > 0)
                .unwrap_or_else(|| started.elapsed().as_micros() as u64);
            let footer = format::format_tty_footer(summary, searched, unit, took_us);
            format::write_tty_footer(&mut *out, &footer, format::tty_color_enabled(false))
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiword_agent_search_with_default_artifact_exclusion() {
        let args: Vec<String> = ["annual", "report", "-e", ".pdf", "--agent"]
            .into_iter()
            .map(String::from)
            .collect();
        let CommandMode::Find(opts) = parse_args(&args).unwrap() else {
            panic!("expected Find mode");
        };
        let (req, need_hidden) = build_find_or_recent_request(&opts, false).unwrap();
        assert!(!need_hidden);
        assert_eq!(req["q"], "annual");
        assert_eq!(req["words"], json!(["report"]));
        assert_eq!(req["ext"], "pdf");
        assert_eq!(req["heatmap"], 8);
        assert_eq!(
            req["not_path_words"],
            json!(["target", "dist", ".venv", "__pycache__"])
        );
    }

    #[test]
    fn include_artifacts_disables_default_agent_exclusions() {
        let args: Vec<String> = ["lib", "--agent", "--include-artifacts", "-H"]
            .into_iter()
            .map(String::from)
            .collect();
        let CommandMode::Find(opts) = parse_args(&args).unwrap() else {
            panic!("expected Find mode");
        };
        let (req, need_hidden) = build_find_or_recent_request(&opts, false).unwrap();
        assert!(need_hidden);
        assert_eq!(req["show_hidden"], true);
        assert!(req.get("not_path_words").is_none());
    }

    #[test]
    fn root_subcommands_parse_and_name_what_the_helper_did() {
        let dir = env::temp_dir();
        let dir_s = dir.to_string_lossy().into_owned();
        assert!(matches!(
            parse_args(&argv(&["--root"])).unwrap(),
            CommandMode::RootList { json: false }
        ));
        assert!(matches!(
            parse_args(&argv(&["root"])).unwrap(),
            CommandMode::Find(_)
        ));
        assert!(matches!(
            parse_args(&argv(&["root", "ls", "-j"])).unwrap(),
            CommandMode::RootList { json: true }
        ));
        let CommandMode::RootAdd { path, .. } =
            parse_args(&argv(&["root", "add", &dir_s])).unwrap()
        else {
            panic!("expected RootAdd");
        };
        assert_eq!(
            path,
            client::strip_verbatim_prefix(fs::canonicalize(&dir).unwrap())
        );
        assert!(parse_args(&argv(&["root", "add"])).is_err());
        assert!(parse_args(&argv(&["root", "add", "/hyperdrive-no-such-dir"])).is_err());
        assert!(parse_args(&argv(&["--root", "bogus"])).is_err());
        assert!(matches!(
            parse_args(&argv(&["root", "cert"])).unwrap(),
            CommandMode::Find(_)
        ));
        // An absent drive cannot be canonicalized; `rm` still sends an absolute path.
        let expected_absent = client::strip_verbatim_prefix(
            std::path::absolute("/hyperdrive-no-such-drive").unwrap(),
        );
        for verb in ["rm", "remove"] {
            let CommandMode::RootRemove { path, .. } =
                parse_args(&argv(&["root", verb, "/hyperdrive-no-such-drive"])).unwrap()
            else {
                panic!("expected RootRemove");
            };
            assert_eq!(path, expected_absent);
        }
        let CommandMode::RootRemove { path, .. } =
            parse_args(&argv(&["root", "rm", "relative-gone-drive"])).unwrap()
        else {
            panic!("expected RootRemove");
        };
        assert!(path.is_absolute(), "{}", path.display());

        let kept = json!({"root":"/mnt/ssd","status":"building","remembered":true});
        assert_eq!(
            root_add_line(&kept),
            "root /mnt/ssd: building (kept across helper restarts)"
        );
        let unsaved = json!({"root":"/mnt/ssd","status":"building","remembered":false});
        assert!(root_add_line(&unsaved).contains("this helper run only"));
        // A helper that predates the field says nothing about it.
        assert_eq!(
            root_add_line(&json!({"root":"/mnt/ssd","status":"exists"})),
            "root /mnt/ssd: exists"
        );
        assert_eq!(
            root_remove_line(&json!({"root":"/mnt/ssd","closed":true})),
            "removed root /mnt/ssd (closed=true)"
        );
        assert_eq!(
            root_remove_line(&json!({"root":"/mnt/ssd","closed":true,"forgotten":true})),
            "forgot root /mnt/ssd (it was not mounted)"
        );

        assert!(matches!(
            parse_args(&argv(&["root", "content"])).unwrap(),
            CommandMode::RootContent {
                action: "status",
                root: None,
                json: false,
                no_wait: false,
            }
        ));
        assert!(matches!(
            parse_args(&argv(&["root", "content", "on", &dir_s, "--json"])).unwrap(),
            CommandMode::RootContent {
                action: "on",
                root: Some(_),
                json: true,
                no_wait: false,
            }
        ));
        assert!(matches!(
            parse_args(&argv(&["root", "content", "rebuild", "--no-wait"])).unwrap(),
            CommandMode::RootContent {
                action: "rebuild",
                root: None,
                json: false,
                no_wait: true,
            }
        ));
        assert!(parse_args(&argv(&["root", "content", "bogus"])).is_err());
    }

    fn argv(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn short_flags_and_aliases() {
        let dir = env::temp_dir();
        let dir_s = dir.to_string_lossy().into_owned();
        let args = argv(&["cfg", "-l", "7", "-d", &dir_s, "-a", "-L", "-j"]);
        let CommandMode::Find(opts) = parse_args(&args).unwrap() else {
            panic!("expected Find mode");
        };
        assert_eq!(opts.limit, Some(7));
        assert_eq!(
            opts.scope,
            Some(client::strip_verbatim_prefix(
                fs::canonicalize(&dir).unwrap()
            ))
        );
        assert!(opts.agent && opts.json && opts.long);
        let CommandMode::Find(opts) = parse_args(&argv(&["x", "-l5", "-e.RS"])).unwrap() else {
            panic!("expected Find mode");
        };
        assert_eq!(opts.limit, Some(5));
        assert_eq!(opts.exts, vec!["RS".to_owned()]);
        assert!(parse_args(&argv(&["x", "-e*"])).is_err());
        assert!(parse_args(&argv(&["x", "-l", "0"])).is_err());
        assert!(matches!(parse_args(&[]).unwrap(), CommandMode::Help));
        assert!(matches!(
            parse_args(&argv(&["--doctor"])).unwrap(),
            CommandMode::Doctor
        ));
        assert!(matches!(
            parse_args(&argv(&["doctor"])).unwrap(),
            CommandMode::Find(_)
        ));
    }

    #[test]
    fn grep_flag_and_subcommands_dispatch_correctly() {
        assert!(matches!(
            parse_args(&argv(&["--grep"])).unwrap(),
            CommandMode::GrepHelp
        ));
        assert!(matches!(
            parse_args(&argv(&["-G"])).unwrap(),
            CommandMode::GrepHelp
        ));
        assert!(matches!(
            parse_args(&argv(&["grep"])).unwrap(),
            CommandMode::Find(_)
        ));
        assert!(matches!(
            parse_args(&argv(&["g"])).unwrap(),
            CommandMode::Find(_)
        ));
        let CommandMode::Grep(opts) =
            parse_args(&argv(&["-e", "rs", "--grep", "fn main", "src"])).unwrap()
        else {
            panic!("expected Grep mode");
        };
        assert_eq!(opts.pattern.as_deref(), Some("fn main"));
        assert_eq!(opts.exts, vec!["rs".to_owned()]);
        assert!(is_grep_invocation(&argv(&["grep", "x"])));
        assert!(is_grep_invocation(&argv(&["g", "x"])));
        assert!(is_grep_invocation(&argv(&["-e", "rs", "--grep", "x"])));
        assert!(!is_grep_invocation(&argv(&["--", "--grep"])));
    }

    #[test]
    fn recent_flag_switches_mode_but_not_after_double_dash() {
        let CommandMode::Recent(opts) = parse_args(&argv(&["--recent", "--since", "2m"])).unwrap()
        else {
            panic!("expected Recent mode");
        };
        assert_eq!(opts.since_secs, Some(120));
        let CommandMode::Find(opts) = parse_args(&argv(&["--", "--recent"])).unwrap() else {
            panic!("expected Find mode");
        };
        assert_eq!(opts.positionals, vec!["--recent".to_owned()]);
    }

    #[test]
    fn duration_and_size_parsers_handle_units() {
        assert_eq!(format::parse_duration_secs("300").unwrap(), 300);
        assert_eq!(format::parse_duration_secs("5m").unwrap(), 300);
        assert_eq!(format::parse_duration_secs("2h").unwrap(), 7200);
        assert_eq!(format::parse_size_bytes("10k").unwrap(), 10 * 1024);
        assert_eq!(format::parse_size_bytes("5m").unwrap(), 5 * 1024 * 1024);
    }

    #[test]
    fn agent_format_factors_windows_paths() {
        let r = json!({
            "took_us": 3,
            "coverage": "complete",
            "folders": [
                {"path": r"C:\Users\godot\_CODE", "bytes": 4096, "files": 10, "folders": 2},
                {"path": r"C:\Users\godot\_WORK", "bytes": 8192, "files": 5, "folders": 1}
            ]
        });
        let s = format::agent_sizes_payload(&[r]);
        assert_eq!(
            s,
            json!({
                "b": r"C:\Users\godot",
                "f": [["_CODE", "4K", 10, 2], ["_WORK", "8K", 5, 1]],
                "us": 3
            })
        );
    }

    #[test]
    fn sizes_accepts_du_and_agent_flags_before_or_after_the_subcommand() {
        let dir = env::temp_dir();
        let dir_s = dir.to_string_lossy().into_owned();
        let sizes = |list: &[&str]| match parse_args(&argv(list)).unwrap() {
            CommandMode::Sizes {
                json, agent, bytes, ..
            } => (json, agent, bytes),
            _ => panic!("expected Sizes for {list:?}"),
        };
        assert_eq!(sizes(&["sizes", "-b", &dir_s]), (false, false, true));
        assert_eq!(sizes(&["sizes", "--bytes", &dir_s]), (false, false, true));
        assert_eq!(sizes(&["sizes", "-sb", &dir_s]), (false, false, true));
        assert_eq!(sizes(&["sizes", "-L", &dir_s]), (false, false, false));
        assert_eq!(
            sizes(&["sizes", "--dereference", "-s", "--summarize", &dir_s]),
            (false, false, false)
        );
        assert_eq!(sizes(&["sizes", "-b", "-h", &dir_s]), (false, false, false));
        assert_eq!(sizes(&["sizes", "-a", &dir_s]), (false, true, true));
        assert_eq!(sizes(&["sizes", "-a", "-h", &dir_s]), (false, true, false));
        assert_eq!(sizes(&["sizes", "-j", &dir_s]), (true, false, false));
        assert_eq!(sizes(&["-b", "sizes", &dir_s]), (false, false, true));
        assert_eq!(sizes(&["-a", "-b", "sizes", &dir_s]), (false, true, true));
        assert_eq!(sizes(&["-j", "sizes"]), (true, false, false));
        assert_eq!(sizes(&["--du", "-sh", &dir_s]), (false, false, false));
        assert_eq!(sizes(&["--sizes", "-sh", &dir_s]), (false, false, false));
        assert!(matches!(
            parse_args(&argv(&["sizes", "--help"])).unwrap(),
            CommandMode::Help
        ));

        let err = parse_args(&argv(&["sizes", "--bogus"])).err().unwrap();
        assert!(err.contains("unknown sizes flag"), "{err}");
        assert_eq!(parse_error_code(&argv(&["sizes", "--bogus"]), &err), 2);
        let missing = parse_args(&argv(&["sizes", "/hyperdrive-no-such-dir"]))
            .err()
            .unwrap();
        assert_eq!(
            parse_error_code(&argv(&["sizes", "/hyperdrive-no-such-dir"]), &missing),
            1
        );
        assert_eq!(
            parse_error_code(&argv(&["g", "--bogus"]), "unknown flag: --bogus"),
            2
        );
        // A find word that is not a sizes flag keeps its meaning.
        assert!(matches!(
            parse_args(&argv(&["-e", "rs", "sizes"])).unwrap(),
            CommandMode::Find(_)
        ));
    }

    #[test]
    fn agent_env_needs_a_pipe_and_an_agent_variable() {
        let with = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert!(agent_env_from(false, with(&[("CLAUDECODE", "1")])));
        assert!(agent_env_from(false, with(&[("GEMINI_CLI", "1")])));
        assert!(agent_env_from(false, with(&[("GROK_CLI", "yes")])));
        assert!(agent_env_from(false, with(&[("GROK_AGENT", "1")])));
        assert!(agent_env_from(
            false,
            with(&[("GROK_SESSION_ID", "sess-123")])
        ));
        assert!(!agent_env_from(true, with(&[("CLAUDECODE", "1")])));
        assert!(agent_env_from(
            true,
            with(&[(
                "ANTIGRAVITY_SOURCE_METADATA",
                "{\"tool\":{\"toolCall\":{\"name\":\"run_command\"}}}"
            )])
        ));
        assert!(!agent_env_from(
            true,
            with(&[
                (
                    "ANTIGRAVITY_SOURCE_METADATA",
                    "{\"tool\":{\"toolCall\":{\"name\":\"run_command\"}}}"
                ),
                ("HYP_FORCE_HUMAN", "1")
            ])
        ));
        assert!(!agent_env_from(false, with(&[])));
        assert!(!agent_env_from(false, with(&[("CLAUDECODE", "")])));
        assert!(!agent_env_from(false, with(&[("CLAUDECODE", "0")])));
        assert!(!agent_env_from(
            false,
            with(&[("CLAUDECODE", "1"), ("HYP_FORCE_HUMAN", "1")])
        ));
    }

    #[test]
    fn human_and_help_full_flags_are_taken_before_double_dash_only() {
        let (args, human, full) = take_output_flags(&argv(&["g", "--human", "x", "--", "--human"]));
        assert!(human && !full);
        assert_eq!(args, argv(&["g", "x", "--", "--human"]));
        let (args, human, full) = take_output_flags(&argv(&["g", "--help-full"]));
        assert!(!human && full);
        assert!(matches!(parse_args(&args).unwrap(), CommandMode::GrepHelp));
        let (args, _, full) = take_output_flags(&argv(&["--help-full"]));
        assert!(full);
        assert!(matches!(parse_args(&args).unwrap(), CommandMode::Help));
    }

    #[test]
    fn agent_help_card_is_a_short_syntax_card() {
        for prog in ["hyp", "hd"] {
            let card = agent_help(prog);
            assert!(card.len() <= 300, "{} bytes:\n{card}", card.len());
            for needle in [
                "g 'A|B' [DIR..] [-.]",
                "g -c PAT DIR..",
                "sizes -b DIR..",
                "QUERY [DIR]",
            ] {
                assert!(card.contains(needle), "{needle} missing:\n{card}");
            }
        }
    }

    #[test]
    fn auto_agent_switches_only_default_output_formats() {
        let grep_agent = |list: &[&str]| {
            let mut mode = parse_args(&argv(list)).unwrap();
            apply_auto_agent(&mut mode);
            let CommandMode::Grep(o) = mode else {
                panic!("expected Grep for {list:?}");
            };
            (o.agent, o.auto_agent)
        };
        assert_eq!(grep_agent(&["g", "needle"]), (true, true));
        assert_eq!(grep_agent(&["g", "-c", "needle"]), (true, true));
        assert_eq!(grep_agent(&["g", "-C", "2", "needle"]), (true, true));
        assert_eq!(grep_agent(&["g", "-a", "needle"]), (true, false));
        for opt_out in ["-j", "--pipe", "--vimgrep", "-0", "-l", "-L", "-o", "-q"] {
            assert_eq!(
                grep_agent(&["g", opt_out, "needle"]),
                (false, false),
                "{opt_out}"
            );
        }
        assert_eq!(grep_agent(&["g", "-h", "needle"]), (false, false));

        let mut sizes = parse_args(&argv(&["--sizes"])).unwrap();
        apply_auto_agent(&mut sizes);
        assert!(matches!(
            sizes,
            CommandMode::Sizes {
                agent: true,
                bytes: true,
                ..
            }
        ));
        let mut sizes = parse_args(&argv(&["sizes", "-h"])).unwrap();
        apply_auto_agent(&mut sizes);
        assert!(matches!(
            sizes,
            CommandMode::Sizes {
                agent: true,
                bytes: false,
                ..
            }
        ));
        let mut sizes = parse_args(&argv(&["sizes", "-b"])).unwrap();
        apply_auto_agent(&mut sizes);
        assert!(matches!(
            sizes,
            CommandMode::Sizes {
                agent: true,
                bytes: true,
                ..
            }
        ));
        let mut sizes = parse_args(&argv(&["sizes", "-j"])).unwrap();
        apply_auto_agent(&mut sizes);
        assert!(matches!(sizes, CommandMode::Sizes { agent: false, .. }));

        let mut find = parse_args(&argv(&["invoice"])).unwrap();
        apply_auto_agent(&mut find);
        let CommandMode::Find(opts) = find else {
            panic!("expected Find");
        };
        assert!(opts.agent && opts.json);
        let (req, _) = build_find_or_recent_request(&opts, false).unwrap();
        assert_eq!(req["not_path_words"][0], "target");
        for opt_out in ["-j", "-0", "--dmenu", "-L"] {
            let mut find = parse_args(&argv(&["invoice", opt_out])).unwrap();
            apply_auto_agent(&mut find);
            let CommandMode::Find(opts) = find else {
                panic!("expected Find");
            };
            assert!(!opts.agent, "{opt_out}");
        }
        let mut recent = parse_args(&argv(&["--recent"])).unwrap();
        apply_auto_agent(&mut recent);
        assert!(matches!(
            recent,
            CommandMode::Recent(SearchOpts { agent: true, .. })
        ));
    }

    #[test]
    fn sizes_bytes_output_matches_du_sb() {
        let replies = [json!({"ok": true, "folders": [
            {"path": "/data/a", "bytes": 15_204_352u64, "files": 3, "folders": 1},
            {"path": "/data/b", "error": "outside_root"}
        ]})];
        let mut buf = Vec::new();
        let failed = format::write_sizes_bytes(&mut buf, &replies, "hyp").unwrap();
        assert!(failed);
        assert_eq!(String::from_utf8(buf).unwrap(), "15204352\t/data/a\n");
        let exact = format::agent_sizes_payload_with(&replies[..1], true);
        assert_eq!(exact["f"][0][1], 15_204_352u64);
        let compact = format::agent_sizes_payload_with(&replies[..1], false);
        assert!(compact["f"][0][1].is_string(), "{compact}");
    }

    #[test]
    fn eval_cli_query_respects_explicit_cwd_without_mutating_process_dir() {
        let root = std::env::temp_dir().join(format!("hd-eval-cwd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sub = root.join("subpkg");
        fs::create_dir_all(&sub).unwrap();
        fs::write(
            sub.join("lib.rs"),
            "pub fn verify_token(x: u8) -> u8 {\n    x + 1\n}\n\npub fn caller() -> u8 {\n    verify_token(2)\n}\n",
        )
        .unwrap();
        fs::write(sub.join(".config"), "SECRET_MODE=off\n").unwrap();

        let proc_cwd_before = std::env::current_dir().unwrap();
        let mut client = None;

        // Relative `.` inside grep, sizes, slice, blast, map, pack, and compound `+` resolves against `sub`
        // rather than the test runner's process CWD.
        let (code, bytes) = eval_cli_query_with_client(
            "hyp",
            &argv(&["g", "-c", "--sizes", "verify_token", ".", "+", "sizes", "."]),
            &sub,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .unwrap();
        assert_eq!(code, 0);
        let txt = String::from_utf8(bytes).unwrap();
        assert!(txt.contains("verify_token") || txt.contains("m=2"), "{txt}");
        assert!(txt.contains("## 2/2 sizes"), "{txt}");
        assert!(txt.ends_with("\n# end\n"), "{txt}");

        let (sl_code, sl_bytes) = eval_cli_query_with_client(
            "hyp",
            &argv(&["slice", "lib.rs#verify_token"]),
            &sub,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .unwrap();
        assert_eq!(sl_code, 0);
        let sl_txt = String::from_utf8(sl_bytes).unwrap();
        assert!(
            sl_txt.contains("pub fn verify_token(x: u8) -> u8 {"),
            "{sl_txt}"
        );

        let (bl_code, bl_bytes) = eval_cli_query_with_client(
            "hyp",
            &argv(&["blast", "verify_token", "."]),
            &sub,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .unwrap();
        assert_eq!(bl_code, 0);
        let bl_txt = String::from_utf8(bl_bytes).unwrap();
        assert!(bl_txt.contains("caller"), "{bl_txt}");

        let (map_code, map_bytes) = eval_cli_query_with_client(
            "hyp",
            &argv(&["map", "."]),
            &sub,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .unwrap();
        assert_eq!(map_code, 0);
        let map_txt = String::from_utf8(map_bytes).unwrap();
        assert!(map_txt.contains("# map "), "{map_txt}");

        // Wave-21 cross-lane parity via MCP in-process evaluator: auto-slice, sizes -d 2,
        // impact (-h and run), and patch --spec --dry-run (while stdin --apply is guarded).
        let (as_code, as_bytes) = eval_cli_query_with_client(
            "hyp",
            &argv(&["./lib.rs#verify_token"]),
            &sub,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .unwrap();
        assert_eq!(as_code, 0);
        let as_txt = String::from_utf8(as_bytes).unwrap();
        assert!(as_txt.contains("pub fn verify_token"), "{as_txt}");

        let (sz_code, sz_bytes) = eval_cli_query_with_client(
            "hyp",
            &argv(&["sizes", "-d", "2", "--top", "5", "."]),
            &sub,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .unwrap();
        assert_eq!(sz_code, 0);
        assert!(String::from_utf8(sz_bytes).unwrap().contains("# end"));

        let (ih_code, ih_bytes) = eval_cli_query_with_client(
            "hyp",
            &argv(&["impact", "-h"]),
            &sub,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .unwrap();
        assert_eq!(ih_code, 0);
        assert!(String::from_utf8(ih_bytes).unwrap().contains("diff-blast"));

        let (im_code, im_bytes) = eval_cli_query_with_client(
            "hyp",
            &argv(&["--impact"]),
            &sub,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .unwrap();
        assert_eq!(im_code, 0);
        assert!(String::from_utf8(im_bytes).unwrap().contains("# impact"));

        let spec = r#"[{"path":"lib.rs","old":"x + 1","new":"x + 2"}]"#;
        let (pt_code, pt_bytes) = eval_cli_query_with_client(
            "hyp",
            &argv(&["patch", "--spec", spec, "--dry-run"]),
            &sub,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .unwrap();
        assert_eq!(pt_code, 0);
        let pt_txt = String::from_utf8(pt_bytes).unwrap();
        assert!(pt_txt.contains("# patch_spec files_written=1"), "{pt_txt}");
        assert!(
            eval_cli_query_with_client(
                "hyp",
                &argv(&["patch", "--apply"]),
                &sub,
                &mut client,
                None,
                EvalFormat::AgentToon,
            )
            .is_err()
        );

        // Help and setup guards work cleanly without touching stdout/stdin.
        let (h_code, h_bytes) = eval_cli_query_with_client(
            "hyp",
            &argv(&["--help"]),
            &sub,
            &mut client,
            None,
            EvalFormat::AgentToon,
        )
        .unwrap();
        assert_eq!(h_code, 0);
        assert!(String::from_utf8(h_bytes).unwrap().contains("g 'A|B'"));
        assert!(
            eval_cli_query_with_client(
                "hyp",
                &argv(&["--setup", "--dry-run"]),
                &sub,
                &mut client,
                None,
                EvalFormat::AgentToon,
            )
            .is_err()
        );
        assert!(
            eval_cli_query_with_client(
                "hyp",
                &argv(&["--trace"]),
                &sub,
                &mut client,
                None,
                EvalFormat::AgentToon,
            )
            .is_err()
        );

        assert_eq!(std::env::current_dir().unwrap(), proc_cwd_before);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn all_bare_words_and_colliding_multiwords_never_hijack_filename_find() {
        let dir = env::temp_dir().join(format!(
            "hd-zero-collision-unit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        let bare_single_words = [
            "setup",
            "revert",
            "doctor",
            "status",
            "info",
            "root",
            "roots",
            "sizes",
            "du",
            "recent",
            "savings",
            "help",
            "version",
            "grep",
            "g",
            "files",
            "context",
            "file",
            "FILE",
            "read",
            "run",
            "map",
            "patch",
            "slice",
            "blast",
            "pack",
            "brief",
            "rename",
            "trace",
            "diag",
            "impact",
            "diff-blast",
            "dedup",
        ];
        for word in bare_single_words {
            let mode = parse_args_at(&argv(&[word]), &dir).unwrap();
            let CommandMode::Find(opts) = mode else {
                panic!(
                    "bare 1-word `hyp {word}` hijacked filename search instead of CommandMode::Find"
                );
            };
            assert_eq!(opts.positionals, vec![word.to_owned()]);
        }

        let colliding_multiwords: &[&[&str]] = &[
            &["setup", "wizard"],
            &["setup", "-e", "py"],
            &["setup", "src"],
            &["revert", "all"],
            &["revert", "-e", "rs"],
            &["doctor", "check"],
            &["status", "bar"],
            &["info", "page"],
            &["roots", "json"],
            &["root", "cert"],
            &["recent", "docs"],
            &["sizes", "report"],
            &["du", "report"],
            &["savings", "plan"],
            &["help", "me"],
            &["version", "bump"],
            &["files", "list"],
            &["context", "menu"],
            &["file", "loader"],
            &["read", "buffer"],
            &["diag", "bundle"],
            &["diff-blast", "report"],
            &["run", "loop"],
            &["patch", "notes"],
            &["slice", "helper"],
            &["dedup", "table"],
            &["map", "view"],
            &["trace", "span"],
        ];
        for query in colliding_multiwords {
            let mode = parse_args_at(&argv(query), &dir).unwrap();
            assert!(
                matches!(mode, CommandMode::Find(_)),
                "multi-word query `hyp {}` hijacked filename search",
                query.join(" ")
            );
        }
        assert!(!matches!(
            parse_args_at(&argv(&["revert", "--all"]), &dir),
            Ok(CommandMode::Revert(_))
        ));
        assert!(matches!(
            parse_args_at(&argv(&["--revert", "--all"]), &dir),
            Ok(CommandMode::Revert(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_slice_converts_existing_file_specs_and_keeps_bare_filenames_as_find() {
        let dir = env::temp_dir().join(format!(
            "hd-auto-slice-unit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join("crates/storage/src")).unwrap();
        fs::write(
            dir.join("crates/storage/src/compaction_engine.rs"),
            "pub struct RaftLogCompactor {\n    pub epoch: u64,\n}\n",
        )
        .unwrap();
        fs::write(dir.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
        let scope = client::strip_verbatim_prefix(fs::canonicalize(&dir).unwrap());

        let check = |args: &[&str]| -> Option<slice::SliceOpts> {
            let CommandMode::Find(opts) = parse_args(&argv(args)).unwrap() else {
                panic!("expected Find for {args:?}");
            };
            try_auto_slice_from_find_in(&opts, &scope)
        };

        let whole = check(&["crates/storage/src/compaction_engine.rs"])
            .expect("existing path with '/' should auto-slice");
        assert_eq!(whole.budget_tokens, AUTO_SLICE_BUDGET_TOKENS);
        assert!(whole.agent && whole.auto_agent);

        assert!(check(&["crates/storage/src/compaction_engine.rs#RaftLogCompactor"]).is_some());
        assert!(check(&["crates/storage/src/compaction_engine.rs:1-3"]).is_some());
        assert!(check(&["crates/storage/src/compaction_engine.rs:2"]).is_some());
        assert!(check(&["Cargo.toml:1-2"]).is_some());
        assert!(check(&["./Cargo.toml"]).is_some());

        // Guards: bare filename without '/', directory, missing path, find flags, and bare `#Sym`
        // stay Find.
        assert!(check(&["Cargo.toml"]).is_none());
        assert!(check(&["crates/storage"]).is_none());
        assert!(check(&["crates/storage/src/missing.rs"]).is_none());
        assert!(check(&["-e", "rs", "crates/storage/src/compaction_engine.rs"]).is_none());
        assert!(check(&["-c", "crates/storage/src/compaction_engine.rs"]).is_none());
        assert!(check(&["-l", "5", "crates/storage/src/compaction_engine.rs"]).is_none());
        assert!(check(&["#RaftLogCompactor"]).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exp_w24_3_dot_flag_dotfile_slice_decl_router_and_symbol_classifier() {
        // 1. Universal `-.` flag parity on Find and Recent.
        let CommandMode::Find(f_dot) =
            parse_args(&argv(&["-.", "AUTH_BYPASS_DEBUG_FLAG"])).unwrap()
        else {
            panic!("expected Find");
        };
        assert!(f_dot.hidden);
        assert_eq!(f_dot.positionals, vec!["AUTH_BYPASS_DEBUG_FLAG"]);
        let CommandMode::Recent(r_dot) = parse_args(&argv(&["recent", "-."])).unwrap() else {
            panic!("expected Recent");
        };
        assert!(r_dot.hidden);

        // 2. Existing dotfile auto-slices (`.env.production` and `-. .env.production`),
        //    while directories (`.config`) and missing dotfiles stay Find.
        let dir = env::temp_dir().join(format!(
            "hd-w24-3-unit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join(".config")).unwrap();
        fs::create_dir_all(dir.join("crates/storage")).unwrap();
        fs::write(dir.join(".env.production"), "API_KEY=secret123\n").unwrap();
        fs::write(dir.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        let scope = client::strip_verbatim_prefix(fs::canonicalize(&dir).unwrap());

        for raw in [&[".env.production"][..], &["-.", ".env.production"][..]] {
            let CommandMode::Find(o) = parse_args_at(&argv(raw), &scope).unwrap() else {
                panic!("expected Find before auto-agent for {raw:?}");
            };
            assert!(
                try_auto_slice_from_find_in(&o, &scope).is_some(),
                "{raw:?} should auto-slice"
            );
        }
        for raw in [&[".config"][..], &[".nonexistent"][..], &["Cargo.toml"][..]] {
            let CommandMode::Find(o) = parse_args_at(&argv(raw), &scope).unwrap() else {
                panic!("expected Find for {raw:?}");
            };
            assert!(
                try_auto_slice_from_find_in(&o, &scope).is_none(),
                "{raw:?} must stay Find"
            );
        }

        // 3. Declaration-keyword pre-router converts `pub trait ...` + optional trailing dir to Grep,
        //    while find-only filters or dotted filenames stay Find.
        let mut decl = parse_args_at(
            &argv(&["pub", "trait", "StateMachineSnapshot", "crates/storage"]),
            &scope,
        )
        .unwrap();
        apply_auto_agent_at(&mut decl, &scope);
        let CommandMode::Grep(g) = decl else {
            panic!("expected declaration query to route to Grep");
        };
        assert_eq!(g.pattern.as_deref(), Some("pub trait StateMachineSnapshot"));
        assert!(g.agent && g.auto_agent && !g.json);
        assert_eq!(g.scopes, vec![scope.join("crates/storage")]);

        for keep_find in [
            &["-t", "f", "pub", "trait"][..],
            &["class", "report.pdf"][..],
            &["pub", "trait", "-j"][..],
        ] {
            let mut m = parse_args_at(&argv(keep_find), &scope).unwrap();
            apply_auto_agent_at(&mut m, &scope);
            assert!(
                matches!(m, CommandMode::Find(_)),
                "{keep_find:?} must stay Find"
            );
        }

        // 4. `looks_like_code_symbol` positive/negative matrix (strictly bounded, never arbitrary regex).
        for yes in [
            "verify_quantum_merkle_proof",
            "AUTH_BYPASS_DEBUG_FLAG",
            "ShardLeaseCoordinator",
            "myVar",
            "TODO",
            "QuorumSignatureVerifier::verify_quorum_sig",
            "node->epoch",
            "StateMachineSnapshot|RaftLogCompactor",
        ] {
            assert!(looks_like_code_symbol(yes), "expected symbol: {yes}");
        }
        for no in [
            "Cargo.toml",
            "foo.rs",
            ".env.production",
            "Makefile",
            "Readme",
            "invoice",
            "target",
            "src/main",
            "*.rs",
            "foo?",
            ".*",
            "[a-z]+",
            "ab",
            "A_1|B_2|C_3|D_4|E_5",
        ] {
            assert!(!looks_like_code_symbol(no), "must not match symbol: {no}");
        }

        // 5. TOON `auto_grep=1` stamp round-trips cleanly through `parse_toon_grep`.
        let sample = b"# base=/repo m=1 files=1 exact scanned=10/10 hid=0\na.rs [def]:\n1: fn foo() {}\n# end\n";
        let stamped = String::from_utf8(stamp_toon_auto_grep(sample)).unwrap();
        let parsed = toon_sigil::parse_toon_grep(&stamped).unwrap();
        assert_eq!(parsed["auto_grep"], 1);
        assert_eq!(parsed["m"], 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exp_w26_6_headless_flags_sizes_and_find_to_grep_escalation() {
        let dir = env::temp_dir();
        let CommandMode::Grep(g_dot_i) =
            parse_args_at(&argv(&["-.", "-i", "SECRET_KEY"]), &dir).unwrap()
        else {
            panic!("expected Grep for -. -i SECRET_KEY");
        };
        assert!(g_dot_i.hidden);
        assert_eq!(g_dot_i.case, "insensitive");
        assert_eq!(g_dot_i.pattern.as_deref(), Some("SECRET_KEY"));

        assert!(matches!(
            parse_args_at(&argv(&["-i", "--help"]), &dir).unwrap(),
            CommandMode::GrepHelp
        ));

        let CommandMode::Find(f_ddash) =
            parse_args_at(&argv(&["--", "--ignore-case"]), &dir).unwrap()
        else {
            panic!("expected Find for -- --ignore-case");
        };
        assert_eq!(f_ddash.positionals, vec!["--ignore-case".to_owned()]);

        assert!(parse_args_at(&argv(&["-t", "f", "-i", "alpha"]), &dir).is_err());

        for ok_sizes in [
            &["sizes", "--include-artifacts"][..],
            &["sizes", "--hidden"],
            &["sizes", "-."],
            &["--include-artifacts", "sizes"],
            &["-.", "sizes"],
        ] {
            assert!(
                matches!(
                    parse_args_at(&argv(ok_sizes), &dir).unwrap(),
                    CommandMode::Sizes { .. }
                ),
                "{ok_sizes:?}"
            );
        }
    }
}
