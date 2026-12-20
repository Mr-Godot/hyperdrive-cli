//! `hyp setup`: registers Hyperdrive (`hyperdrive-mcp`, plus native `hyp` tools for Pi and
//! Oh-My-Pi) in the configuration of 27 AI coding agents on macOS, Linux and Windows.
//!
//! Port of `hyp-agent-setup.py`. Safe by default: only agents whose binary or config directory
//! exists are touched (unless `--all` or `--agent SLUG`), existing settings and other MCP
//! servers are preserved, and every write is atomic (temporary file plus rename).
//!
//! JSON configs are parsed and re-serialized with an order-preserving model that mirrors Python's
//! `json.loads` / `json.dumps(indent=2)` (insertion order, `ensure_ascii`), so user files keep
//! their key order.

use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// The 27 supported agents, in the order they are configured and reported.
pub const AGENT_SLUGS: [&str; 27] = [
    "claude",
    "claude-desktop",
    "agy",
    "gemini",
    "grok",
    "hermes",
    "openclaw",
    "omp",
    "pi",
    "opencode",
    "codex",
    "cursor",
    "windsurf",
    "zed",
    "copilot",
    "cline",
    "roo-code",
    "kilo",
    "continue",
    "goose",
    "amp",
    "kiro",
    "qwen",
    "droid",
    "devin",
    "qoder",
    "kimi",
];

/// Extra accepted `--agent` spellings.
const SLUG_ALIASES: [&str; 1] = ["oh-my-pi"];

pub const STATUS_UPDATED: &str = "updated";
pub const STATUS_ALREADY: &str = "already_configured";
pub const STATUS_REVERTED: &str = "reverted";
pub const STATUS_CLEAN: &str = "already_clean";
pub const STATUS_SKIPPED: &str = "skipped_not_installed";

/// Environment variables the setup reads (snapshotted once into [`SetupEnv`]).
const ENV_KEYS: [&str; 17] = [
    "CLAUDE_CONFIG_DIR",
    "XDG_CONFIG_HOME",
    "ANTIGRAVITY_CLI_CONFIG_DIR",
    "GROK_HOME",
    "HYP_GROK_MCP",
    "HERMES_HOME",
    "PI_CONFIG_DIR",
    "PI_CODING_AGENT_DIR",
    "CODEX_HOME",
    "CURSOR_CONFIG_DIR",
    "COPILOT_HOME",
    "QWEN_HOME",
    "QODER_CONFIG_DIR",
    "KIMI_CODE_HOME",
    "APPDATA",
    "LOCALAPPDATA",
    "PATHEXT",
];

const MCP_PLACEHOLDER: &str = "hyperdrive-mcp";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetupOpts {
    pub all: bool,
    pub agents: Vec<String>,
    pub content_index: bool,
    pub dry_run: bool,
    pub json: bool,
    /// `--mcp-unified` / `--unified`: register short `hd` server with `HYP_MCP_UNIFIED=1`.
    pub mcp_unified: bool,
    /// `--no-exec`: with `--mcp-unified`, omit `HYP_MCP_ALLOW_EXEC=1` (keep `run`/`rename --verify` blocked in MCP).
    pub no_exec: bool,
    /// `--slim-tools`: deny built-in `Grep`/`Glob` (plus non-coding bloat tools & `ENABLE_TOOL_SEARCH=false` with `--mcp-unified`).
    pub slim_tools: bool,
    /// `--eager-mcp`: set `ENABLE_TOOL_SEARCH=false` (and allow `mcp__hd__hd` / `mcp__hyperdrive`) in Claude `settings.json` without denying any built-in tools.
    pub eager_mcp: bool,
    /// `--rules`: also upsert the managed `hyp` idiom card into agent instruction files.
    pub rules: bool,
    /// `--claude-hook`: wire native `<2ms` `hyp --claude-hook` into Claude `.claude/settings.json` `hooks.PreToolUse` (`Grep|Glob`).
    pub claude_hook: bool,
    /// `--no-mcp`: skip writing `mcpServers` for hook-capable CLI agents (`claude`) so zero MCP tool-schema tokens are billed.
    pub no_mcp: bool,
    /// `--print-rules`: print the idiom card and exit.
    pub print_rules: bool,
    /// `--revert` / `--uninstall`: remove Hyperdrive MCP entries, rules, hooks, shims, and links.
    pub revert: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RevertOpts {
    pub all: bool,
    pub agents: Vec<String>,
    pub dry_run: bool,
    pub json: bool,
}

impl SetupOpts {
    pub fn to_revert_opts(&self) -> RevertOpts {
        RevertOpts {
            all: self.all,
            agents: self.agents.clone(),
            dry_run: self.dry_run,
            json: self.json,
        }
    }
}

/// Start marker of the managed `hyp` idiom card.
pub const HYP_RULES_START: &str = "<!-- hyp:start -->";
/// End marker of the managed `hyp` idiom card.
pub const HYP_RULES_END: &str = "<!-- hyp:end -->";
/// The 1-turn `hyp` idiom card (`<= 80` `o200k_base` inner tokens, `295` B total) for agent instruction files.
pub const HYP_RULES_BLOCK: &str = "<!-- hyp:start -->
Use hyp: 1-call batch, not rg/grep/find/du/--help;exact/eof=full (skip Read)
hyp g 'A|B' [DIR..] [-.] hidden;slice f#S|f:a-b.. (no sed);blast S;sizes; g -c
patch (f.. --old A --new B)+|rename Old New (code-only) [--verify 'CMD'];brief;run -- CMD;trace;impact
<!-- hyp:end -->
";

/// CLI-first `<= 240` B idiom card for `.grok/AGENTS.md` (`#152`, `#159`, `#173`):
/// keeps native parallel `grep`/`glob`/`read_file` 1-turn batching on `>=10`-file repos, skips
/// `<10`-file/greenfield dirs or known paths, and directs bounded reads (`limit<=180`).
pub const GROK_RULES_BLOCK: &str = "<!-- hyp:start -->
On >=10 files, batch parallel grep/glob/read_file calls in 1 turn (hyp hooks accelerate) or `hyp g 'A|B' [DIR]`; never run hyp on <10-file/greenfield dirs or known paths; read bounded (`limit<=180`).
<!-- hyp:end -->
";

/// Minimal `<= 240` B idiom card for `~/.claude/CLAUDE.md` (`#143`, `#144`, `#159`, `#173`):
/// preserves parallel `Grep`/`Glob`/`Read` 1-turn batching on `>=10`-file repos, skips
/// `<10`-file/greenfield dirs or known paths, and directs bounded Read spans (`limit<=180`).
pub const CLAUDE_RULES_BLOCK: &str = "<!-- hyp:start -->
On >=10 files, search via Bash with `hyp g 'A|B' [DIR]` or `hyp --files -g '*.py'` (not grep/rg/find; skip hyp on <10-file/greenfield dirs or known paths) and Read bounded (`limit<=180`).
<!-- hyp:end -->
";

/// Minimal `<= 240` B idiom card for Antigravity `~/.gemini/GEMINI.md` (`#172`):
/// adds `<10`-file greenfield guard, parallel `hd_grep`/`hd_find`/`read_file` batching, and bounded `read_file` spans.
pub const AGY_RULES_BLOCK: &str = "<!-- hyp:start -->
On >=10 files, batch parallel hd_grep/hd_find (or `hyp g 'A|B' [DIR]`) + bounded read_file (`<=180` lines) in 1 turn; skip hyp/hd_* on <10-file/greenfield dirs or known paths.
<!-- hyp:end -->
";

/// CLI-only `<= 240` B idiom card for Antigravity `~/.gemini/GEMINI.md` when `--no-mcp` is active (`#180`).
pub const AGY_NO_MCP_RULES_BLOCK: &str = "<!-- hyp:start -->
On >=10 files, search via run_command `hyp g 'A|B' [DIR]` or `hyp --files -g '*.py'` (not grep/rg/find; skip hyp on <10-file/greenfield dirs or known paths) and read_file bounded (`<=180` lines).
<!-- hyp:end -->
";

/// Legacy marker retained for idempotent upgrade cleanup and `--revert` of Wave 32-40
/// `UserPromptSubmit` rules hooks in `~/.claude/settings.json`.
const CLAUDE_RULES_HOOK_MARKER: &str = "Use hyp for search";
const CLAUDE_PRETOOLUSE_HOOK_MARKER: &str = "--claude-hook";

/// Parses the arguments after the word `setup`. `Ok(None)` means print help.
pub fn parse_setup_args(args: &[String]) -> Result<Option<SetupOpts>, String> {
    let mut opts = SetupOpts::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => return Ok(None),
            "--agents" => {}
            "--all" => opts.all = true,
            "--content-index" => opts.content_index = true,
            "--dry-run" => opts.dry_run = true,
            "--json" => opts.json = true,
            "--mcp-unified" | "--unified" => opts.mcp_unified = true,
            "--no-exec" => opts.no_exec = true,
            "--slim-tools" => opts.slim_tools = true,
            "--eager-mcp" => opts.eager_mcp = true,
            "--rules" => opts.rules = true,
            "--claude-hook" => opts.claude_hook = true,
            "--no-mcp" => opts.no_mcp = true,
            "--print-rules" => opts.print_rules = true,
            "--revert" | "--uninstall" => opts.revert = true,
            "--agent" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Err("setup: --agent needs a SLUG".into());
                };
                opts.agents.push(validate_slug(v)?);
            }
            _ if a.starts_with("--agent=") => {
                opts.agents.push(validate_slug(&a["--agent=".len()..])?);
            }
            _ => {
                return Err(format!(
                    "setup: unknown argument '{a}' (see 'setup --help')"
                ));
            }
        }
        i += 1;
    }
    if opts.revert && opts.print_rules {
        return Err("setup: --revert cannot be combined with --print-rules".into());
    }
    Ok(Some(opts))
}

/// Parses the arguments after the word `revert`. `Ok(None)` means print help.
pub fn parse_revert_args(args: &[String]) -> Result<Option<RevertOpts>, String> {
    let mut opts = RevertOpts::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => return Ok(None),
            "--agents" => {}
            "--all" => opts.all = true,
            "--dry-run" => opts.dry_run = true,
            "--json" => opts.json = true,
            "--agent" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Err("revert: --agent needs a SLUG".into());
                };
                opts.agents.push(validate_slug_for("revert", v)?);
            }
            _ if a.starts_with("--agent=") => {
                opts.agents
                    .push(validate_slug_for("revert", &a["--agent=".len()..])?);
            }
            _ => {
                return Err(format!(
                    "revert: unknown argument '{a}' (see 'revert --help')"
                ));
            }
        }
        i += 1;
    }
    Ok(Some(opts))
}

fn validate_slug(raw: &str) -> Result<String, String> {
    validate_slug_for("setup", raw)
}

fn validate_slug_for(cmd: &str, raw: &str) -> Result<String, String> {
    let slug = raw.trim().to_ascii_lowercase();
    if AGENT_SLUGS.contains(&slug.as_str()) || SLUG_ALIASES.contains(&slug.as_str()) {
        Ok(slug)
    } else {
        Err(format!(
            "{cmd}: unknown agent '{raw}'; valid: {}, {}",
            AGENT_SLUGS.join(", "),
            SLUG_ALIASES.join(", ")
        ))
    }
}

pub fn setup_help_text(prog: &str) -> String {
    format!(
        "\
{prog} --setup: register (or revert) Hyperdrive across 27 AI coding agents

USAGE:
  {prog} --setup [--agents] [--all | --agent SLUG...] [--mcp-unified [--no-exec]] [--eager-mcp] [--slim-tools] [--content-index] [--rules] [--dry-run] [--json]
  {prog} --setup --revert [--all | --agent SLUG...] [--dry-run] [--json]
  {prog} --setup --print-rules

Adds the hyperdrive MCP server, CLI links (hd, hgrep, hfind), and native hyp tools for Pi
and Oh-My-Pi to every detected agent's config. Idempotent: other settings and MCP servers
are preserved. Pass --revert (or '{prog} --revert') to remove all Hyperdrive additions cleanly.
Note: bare '{prog} setup' searches filenames for 'setup'; pass --setup (or 'setup --agents').

FLAGS:
  --agents           configure detected agents (the default action)
  --all              also configure (or revert) agents that are not currently detected
  --agent SLUG       configure (or revert) only this agent (repeatable, also --agent=SLUG)
  --mcp-unified      register short 'hd' MCP server with HYP_MCP_UNIFIED=1 and HYP_MCP_ALLOW_EXEC=1
  --no-exec          with --mcp-unified, omit HYP_MCP_ALLOW_EXEC=1
  --eager-mcp        set ENABLE_TOOL_SEARCH=false in Claude settings.json without denying built-in tools
  --slim-tools       deny Grep/Glob (+ non-coding bloat & ENABLE_TOOL_SEARCH=false with --mcp-unified) in Claude settings.json
  --content-index    also ask the helper to turn on the Tier 2 content index
  --rules            also add the managed hyp idiom card + Claude PreToolUse X-Ray hook
  --claude-hook      wire native <2ms 'hyp --claude-hook' PreToolUse (Grep|Glob) into Claude settings.json
  --print-rules      print the hyp idiom card and exit
  --revert           remove Hyperdrive MCP entries, rules, hooks, shims, and links (alias: --uninstall)
  --uninstall        same as --revert
  --dry-run          report planned changes without writing anything
  --json             print a machine-readable JSON summary
  -h, --help         show this help

AGENTS:
  {}

ENVIRONMENT:
  HYPERDRIVE_MCP     path to hyperdrive-mcp (default: next to {prog}, then
                     ~/bin, ~/.local/bin, FastFinder.app, /usr/local/bin, PATH)",
        AGENT_SLUGS.join(", ")
    )
}

pub fn revert_help_text(prog: &str) -> String {
    format!(
        "\
{prog} --revert: remove Hyperdrive MCP entries, hooks, rules, shims, and CLI links cleanly

USAGE:
  {prog} --revert [--all | --agent SLUG...] [--dry-run] [--json]
  {prog} --setup --revert [--all | --agent SLUG...] [--dry-run] [--json]

Atomically removes Hyperdrive ('hyperdrive' and 'hd') MCP servers from JSON, TOML, and YAML
configs, strips managed <!-- hyp:start -->..<!-- hyp:end --> blocks from rules files, cleans
Hyperdrive hooks/permissions from Claude settings.json, deletes Pi/Oh-My-Pi hyp extensions,
and removes sibling hd/hyp, hgrep, and hfind symlinks created by '{prog} --setup' while preserving user settings.
Note: bare '{prog} revert' searches filenames for 'revert'; pass --revert.

FLAGS:
  --all              inspect all 27 agent config paths even when the agent is not detected
  --agent SLUG       revert only this agent (repeatable, also --agent=SLUG)
  --dry-run          report planned removals without modifying any file
  --json             print a machine-readable JSON summary
  -h, --help         show this help

AGENTS:
  {}",
        AGENT_SLUGS.join(", ")
    )
}

// ---------------------------------------------------------------------------------------------
// Environment snapshot
// ---------------------------------------------------------------------------------------------

/// Python `platform.system()` branches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOs {
    MacOs,
    Windows,
    Other,
}

impl HostOs {
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            HostOs::MacOs
        } else if cfg!(windows) {
            HostOs::Windows
        } else {
            HostOs::Other
        }
    }
}

/// Everything the setup reads from the process environment, so the core is testable.
#[derive(Debug, Clone)]
pub struct SetupEnv {
    pub os: HostOs,
    pub home: PathBuf,
    pub xdg_config: PathBuf,
    /// Relevant environment variables (see `ENV_KEYS`). Empty values count as unset.
    pub vars: HashMap<String, String>,
    /// `PATH` entries, used like `shutil.which`.
    pub path_dirs: Vec<PathBuf>,
    /// System bin dirs probed by `has_bin` (`/opt/homebrew/bin`, `/usr/local/bin`).
    pub system_bin_dirs: Vec<PathBuf>,
    pub hyp_bin: String,
    pub mcp_bin: String,
}

impl SetupEnv {
    /// Snapshot of the real process environment, with empty binary paths.
    pub fn from_process() -> Result<Self, String> {
        let home_var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        let home = env::var_os(home_var)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| format!("setup: {home_var} is not set"))?;
        let mut vars = HashMap::new();
        for key in ENV_KEYS {
            if let Some(v) = env::var_os(key) {
                vars.insert(key.to_owned(), v.to_string_lossy().into_owned());
            }
        }
        let xdg_config = vars
            .get("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        let path_dirs = match env::var_os("PATH") {
            Some(p) => env::split_paths(&p)
                .filter(|d| !d.as_os_str().is_empty())
                .collect(),
            None if cfg!(unix) => vec![PathBuf::from("/bin"), PathBuf::from("/usr/bin")],
            None => Vec::new(),
        };
        Ok(SetupEnv {
            os: HostOs::current(),
            home,
            xdg_config,
            vars,
            path_dirs,
            system_bin_dirs: vec![
                PathBuf::from("/opt/homebrew/bin"),
                PathBuf::from("/usr/local/bin"),
            ],
            hyp_bin: String::new(),
            mcp_bin: String::new(),
        })
    }

    fn var(&self, key: &str) -> Option<&str> {
        self.vars
            .get(key)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    fn dir_var(&self, key: &str, default: PathBuf) -> PathBuf {
        self.var(key).map(PathBuf::from).unwrap_or(default)
    }

    /// Opt-in flag (`HYP_GROK_MCP=1`) to register Hyperdrive MCP in Grok's `config.toml`;
    /// by default Grok is CLI-first to avoid deferred `search_tool` -> `use_tool` turn overhead (`#152`).
    fn grok_mcp_enabled(&self) -> bool {
        self.var("HYP_GROK_MCP").is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
    }

    /// `has_bin` from the Python script: fixed extra dirs, then a PATH lookup.
    fn has_bin(&self, name: &str) -> bool {
        let home = &self.home;
        let extra = [
            home.join(".local").join("bin"),
            home.join(".bun").join("bin"),
            home.join("bin"),
            home.join(".grok").join("bin"),
        ];
        extra
            .iter()
            .chain(self.system_bin_dirs.iter())
            .any(|d| is_exec_file(&d.join(name)))
            || self.which(name).is_some()
    }

    /// `shutil.which` over `path_dirs` (PATHEXT aware on Windows).
    fn which(&self, name: &str) -> Option<PathBuf> {
        let candidates: Vec<String> = if cfg!(windows) {
            let pathext = self
                .var("PATHEXT")
                .unwrap_or(".COM;.EXE;.BAT;.CMD;.VBS;.JS;.WS;.MSC");
            let exts: Vec<&str> = pathext.split(';').filter(|e| !e.is_empty()).collect();
            let lower = name.to_ascii_lowercase();
            if exts
                .iter()
                .any(|e| lower.ends_with(&e.to_ascii_lowercase()))
            {
                vec![name.to_owned()]
            } else {
                exts.iter().map(|e| format!("{name}{e}")).collect()
            }
        } else {
            vec![name.to_owned()]
        };
        for dir in &self.path_dirs {
            for cand in &candidates {
                let p = dir.join(cand);
                if is_exec_nondir(&p) {
                    return Some(p);
                }
            }
        }
        None
    }
}

#[cfg(unix)]
fn access_ok(path: &Path, mode: libc::c_int) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c` is a valid NUL-terminated path for the duration of the call.
    unsafe { libc::access(c.as_ptr(), mode) == 0 }
}

/// `os.access(p, os.X_OK)` (always true on Windows, like Python).
#[cfg(unix)]
fn x_ok(path: &Path) -> bool {
    access_ok(path, libc::X_OK)
}

#[cfg(not(unix))]
fn x_ok(_path: &Path) -> bool {
    true
}

/// `p.is_file() and os.access(p, os.X_OK)`.
fn is_exec_file(path: &Path) -> bool {
    path.is_file() && x_ok(path)
}

/// `shutil.which` access check: exists, executable, not a directory.
fn is_exec_nondir(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| !m.is_dir()) && x_ok(path)
}

fn exe_name(stem: &str) -> String {
    if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_owned()
    }
}

/// `detect_binaries` search dirs.
fn bin_search_dirs(env: &SetupEnv) -> Vec<PathBuf> {
    let mut dirs = vec![env.home.join("bin"), env.home.join(".local").join("bin")];
    if !env.system_bin_dirs.is_empty() {
        dirs.push(PathBuf::from("/Applications/FastFinder.app/Contents/MacOS"));
        dirs.extend(env.system_bin_dirs.iter().cloned());
    }
    if cfg!(windows)
        && let Some(local) = env.var("LOCALAPPDATA")
    {
        dirs.insert(0, Path::new(local).join("Programs").join("FastFinder"));
        dirs.insert(1, Path::new(local).join("FastFinder").join("bin"));
    }
    dirs
}

fn is_hd_or_hyp(exe: &Path) -> bool {
    exe.file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("hd") || s.eq_ignore_ascii_case("hyp"))
}

/// The running `hd`/`hyp`, else the Python search order, else PATH.
fn detect_hyp_bin(env: &SetupEnv, exe: Option<&Path>) -> String {
    if let Some(exe) = exe
        && is_hd_or_hyp(exe)
    {
        return exe.to_string_lossy().into_owned();
    }
    let names = [exe_name("hyp"), exe_name("hd")];
    for dir in bin_search_dirs(env) {
        for n in &names {
            let cand = dir.join(n);
            if is_exec_file(&cand) {
                return cand.to_string_lossy().into_owned();
            }
        }
    }
    env.which("hyp")
        .or_else(|| env.which("hd"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// `HYPERDRIVE_MCP`, then next to the running exe, then the Python search order, then PATH.
fn detect_mcp_bin(
    env: &SetupEnv,
    exe: Option<&Path>,
    override_var: Option<&str>,
) -> Option<String> {
    if let Some(v) = override_var.filter(|v| !v.is_empty()) {
        return Some(v.to_owned());
    }
    let name = exe_name("hyperdrive-mcp");
    if let Some(dir) = exe.and_then(Path::parent) {
        let cand = dir.join(&name);
        if is_exec_file(&cand) {
            return Some(cand.to_string_lossy().into_owned());
        }
    }
    for dir in bin_search_dirs(env) {
        let cand = dir.join(&name);
        if is_exec_file(&cand) {
            return Some(cand.to_string_lossy().into_owned());
        }
    }
    env.which("hyperdrive-mcp")
        .map(|p| p.to_string_lossy().into_owned())
}

// ---------------------------------------------------------------------------------------------
// Order-preserving JSON (Python json.loads / json.dumps(indent=2) semantics)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum J {
    Null,
    Bool(bool),
    /// Raw number token, written back verbatim.
    Num(String),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl PartialEq for J {
    /// Python equality: dicts compare without regard to key order, numbers by value.
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (J::Null, J::Null) => true,
            (J::Bool(a), J::Bool(b)) => a == b,
            (J::Num(a), J::Num(b)) => {
                a == b || matches!((a.parse::<f64>(), b.parse::<f64>()), (Ok(x), Ok(y)) if x == y)
            }
            (J::Str(a), J::Str(b)) => a == b,
            (J::Arr(a), J::Arr(b)) => a == b,
            (J::Obj(a), J::Obj(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .all(|(k, v)| b.iter().any(|(k2, v2)| k == k2 && v == v2))
            }
            _ => false,
        }
    }
}

fn js(s: &str) -> J {
    J::Str(s.to_owned())
}

fn jobj(pairs: Vec<(&str, J)>) -> J {
    J::Obj(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn obj_get<'a>(obj: &'a [(String, J)], key: &str) -> Option<&'a J> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// `d[key] = value`: replaces in place (keeping position) or appends.
fn obj_set(obj: &mut Vec<(String, J)>, key: &str, value: J) {
    if let Some(slot) = obj.iter_mut().find(|(k, _)| k == key) {
        slot.1 = value;
    } else {
        obj.push((key.to_owned(), value));
    }
}

const MAX_JSON_DEPTH: usize = 512;

struct JsonParser<'a> {
    b: &'a [u8],
    s: &'a str,
    i: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn err<T>(&self, msg: &str) -> Result<T, String> {
        let line = 1 + self.b[..self.i.min(self.b.len())]
            .iter()
            .filter(|&&c| c == b'\n')
            .count();
        Err(format!("{msg} at line {line} (byte {})", self.i))
    }

    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn eat(&mut self, lit: &str) -> bool {
        if self.s[self.i..].starts_with(lit) {
            self.i += lit.len();
            true
        } else {
            false
        }
    }

    fn value(&mut self) -> Result<J, String> {
        self.ws();
        let Some(&c) = self.b.get(self.i) else {
            return self.err("expecting value");
        };
        match c {
            b'"' => Ok(J::Str(self.string()?)),
            b'{' => self.object(),
            b'[' => self.array(),
            b'n' if self.eat("null") => Ok(J::Null),
            b't' if self.eat("true") => Ok(J::Bool(true)),
            b'f' if self.eat("false") => Ok(J::Bool(false)),
            b'N' if self.eat("NaN") => Ok(J::Num("NaN".into())),
            b'I' if self.eat("Infinity") => Ok(J::Num("Infinity".into())),
            b'-' if self.s[self.i..].starts_with("-Infinity") => {
                self.i += "-Infinity".len();
                Ok(J::Num("-Infinity".into()))
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => self.err("expecting value"),
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        self.i - start
    }

    /// `-?(?:0|[1-9]\d*)(\.\d+)?([eE][-+]?\d+)?`
    fn number(&mut self) -> Result<J, String> {
        let start = self.i;
        if self.b[self.i] == b'-' {
            self.i += 1;
        }
        match self.b.get(self.i) {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => {
                self.i = start;
                return self.err("expecting value");
            }
        }
        if self.b.get(self.i) == Some(&b'.') {
            let save = self.i;
            self.i += 1;
            if self.digits() == 0 {
                self.i = save;
            }
        }
        if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
            let save = self.i;
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                self.i = save;
            }
        }
        Ok(J::Num(py_number_text(&self.s[start..self.i])))
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let Some(h) = self.s.get(self.i..self.i + 4) else {
            return self.err("invalid \\uXXXX escape");
        };
        let Ok(v) = u32::from_str_radix(h, 16) else {
            return self.err("invalid \\uXXXX escape");
        };
        if !h.bytes().all(|c| c.is_ascii_hexdigit()) {
            return self.err("invalid \\uXXXX escape");
        }
        self.i += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, String> {
        self.i += 1; // opening quote
        let mut out = String::new();
        loop {
            let run = self.i;
            while self.i < self.b.len() && !matches!(self.b[self.i], b'"' | b'\\' | 0..=0x1f) {
                self.i += 1;
            }
            out.push_str(&self.s[run..self.i]);
            match self.b.get(self.i) {
                None => return self.err("unterminated string"),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let Some(&e) = self.b.get(self.i) else {
                        return self.err("unterminated string");
                    };
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) && self.s[self.i..].starts_with("\\u")
                            {
                                let save = self.i;
                                self.i += 2;
                                let lo = self.hex4()?;
                                if (0xDC00..0xE000).contains(&lo) {
                                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                } else {
                                    self.i = save;
                                }
                            }
                            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                        }
                        _ => {
                            self.i -= 1;
                            return self.err("invalid escape");
                        }
                    }
                }
                Some(_) => return self.err("invalid control character in string"),
            }
        }
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return self.err("nesting too deep");
        }
        Ok(())
    }

    fn object(&mut self) -> Result<J, String> {
        self.enter()?;
        self.i += 1;
        let mut pairs: Vec<(String, J)> = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            self.depth -= 1;
            return Ok(J::Obj(pairs));
        }
        loop {
            self.ws();
            if self.b.get(self.i) != Some(&b'"') {
                return self.err("expecting property name enclosed in double quotes");
            }
            let key = self.string()?;
            self.ws();
            if self.b.get(self.i) != Some(&b':') {
                return self.err("expecting ':' delimiter");
            }
            self.i += 1;
            let v = self.value()?;
            obj_set(&mut pairs, &key, v);
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(J::Obj(pairs));
                }
                _ => return self.err("expecting ',' delimiter"),
            }
        }
    }

    fn array(&mut self) -> Result<J, String> {
        self.enter()?;
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b']') {
            self.i += 1;
            self.depth -= 1;
            return Ok(J::Arr(items));
        }
        loop {
            items.push(self.value()?);
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(J::Arr(items));
                }
                _ => return self.err("expecting ',' delimiter"),
            }
        }
    }
}

/// How Python re-renders a parsed JSON number token: ints verbatim (`-0` becomes `0`), floats
/// with `float.__repr__` (`1.50` -> `1.5`, `1e5` -> `100000.0`, `1e16` -> `1e+16`).
fn py_number_text(raw: &str) -> String {
    if !raw.contains(['.', 'e', 'E']) {
        return if raw == "-0" { "0".into() } else { raw.into() };
    }
    let Ok(f) = raw.parse::<f64>() else {
        return raw.into();
    };
    py_float_repr(f)
}

fn py_float_repr(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    let sign = if f.is_sign_negative() { "-" } else { "" };
    // Shortest round-trip digits: "d[.ddd]e<exp>".
    let sci = format!("{:e}", f.abs());
    let (mant, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    if (-4..16).contains(&exp) {
        let point = exp + 1; // digits before the decimal point
        let (int_part, frac_part) = if point <= 0 {
            (
                "0".to_owned(),
                format!("{}{digits}", "0".repeat((-point) as usize)),
            )
        } else if point as usize >= digits.len() {
            (
                format!("{digits}{}", "0".repeat(point as usize - digits.len())),
                String::new(),
            )
        } else {
            (
                digits[..point as usize].to_owned(),
                digits[point as usize..].to_owned(),
            )
        };
        let frac = if frac_part.is_empty() {
            "0".to_owned()
        } else {
            frac_part
        };
        format!("{sign}{int_part}.{frac}")
    } else {
        let mantissa = if digits.len() > 1 {
            format!("{}.{}", &digits[..1], &digits[1..])
        } else {
            digits
        };
        let esign = if exp < 0 { '-' } else { '+' };
        format!("{sign}{mantissa}e{esign}{:02}", exp.abs())
    }
}

fn parse_json(s: &str) -> Result<J, String> {
    let mut p = JsonParser {
        b: s.as_bytes(),
        s,
        i: 0,
        depth: 0,
    };
    let v = p.value()?;
    p.ws();
    if p.i != p.b.len() {
        return p.err("extra data");
    }
    Ok(v)
}

/// `json.dumps(s)` with `ensure_ascii=True`.
fn py_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    push_json_str(&mut out, s);
    out
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

fn push_indent(out: &mut String, n: usize) {
    out.extend(std::iter::repeat_n(' ', n));
}

fn dump_into(out: &mut String, v: &J, level: usize) {
    match v {
        J::Null => out.push_str("null"),
        J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        J::Num(raw) => out.push_str(raw),
        J::Str(s) => push_json_str(out, s),
        J::Arr(items) if items.is_empty() => out.push_str("[]"),
        J::Obj(pairs) if pairs.is_empty() => out.push_str("{}"),
        J::Arr(items) => {
            out.push('[');
            for (n, item) in items.iter().enumerate() {
                out.push_str(if n == 0 { "\n" } else { ",\n" });
                push_indent(out, (level + 1) * 2);
                dump_into(out, item, level + 1);
            }
            out.push('\n');
            push_indent(out, level * 2);
            out.push(']');
        }
        J::Obj(pairs) => {
            out.push('{');
            for (n, (k, item)) in pairs.iter().enumerate() {
                out.push_str(if n == 0 { "\n" } else { ",\n" });
                push_indent(out, (level + 1) * 2);
                push_json_str(out, k);
                out.push_str(": ");
                dump_into(out, item, level + 1);
            }
            out.push('\n');
            push_indent(out, level * 2);
            out.push('}');
        }
    }
}

/// `json.dumps(v, indent=2)`.
fn py_dumps(v: &J) -> String {
    let mut out = String::new();
    dump_into(&mut out, v, 0);
    out
}

/// Python `str.isspace()` (also the Unicode `\s` of `re`).
fn py_isspace(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn py_strip(s: &str) -> &str {
    s.trim_matches(py_isspace)
}

/// Strips `//` and `/* */` comments, then trailing commas before `}` or `]`, both only outside
/// JSON string literals, so JSONC parses cleanly.
fn strip_jsonc_comments(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut out: Vec<char> = Vec::with_capacity(n);
    let mut i = 0;
    let mut in_str = false;
    while i < n {
        let ch = chars[i];
        if in_str {
            out.push(ch);
            if ch == '\\' && i + 1 < n {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if ch == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '/' && i + 1 < n && chars[i + 1] == '/' {
            i += 2;
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && i + 1 < n && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < n && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        out.push(ch);
        i += 1;
    }

    // Trailing commas: `,(\s*[}\]])` -> `\1`, outside strings only.
    let mut cleaned = String::with_capacity(out.len());
    let mut in_str = false;
    let mut i = 0;
    while i < out.len() {
        let ch = out[i];
        if in_str {
            cleaned.push(ch);
            if ch == '\\' && i + 1 < out.len() {
                cleaned.push(out[i + 1]);
                i += 2;
                continue;
            }
            if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
            cleaned.push(ch);
        } else if ch == ',' {
            let mut j = i + 1;
            while j < out.len() && py_isspace(out[j]) {
                j += 1;
            }
            if !matches!(out.get(j), Some('}' | ']')) {
                cleaned.push(ch);
            }
        } else {
            cleaned.push(ch);
        }
        i += 1;
    }
    cleaned
}

// ---------------------------------------------------------------------------------------------
// File helpers
// ---------------------------------------------------------------------------------------------

/// `Path.read_text(encoding="utf-8", errors="replace")` with universal newlines.
fn read_text(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let s = String::from_utf8_lossy(&bytes);
    if s.contains('\r') {
        Ok(s.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        Ok(s.into_owned())
    }
}

#[cfg(unix)]
fn existing_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    if !path.is_file() {
        return None;
    }
    fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
        .filter(|m| *m != 0)
}

#[cfg(not(unix))]
fn existing_mode(_path: &Path) -> Option<u32> {
    None
}

fn write_tmp(tmp: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let mut f = opts.open(tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Writes `content` via `.<name>.<pid>.tmp` plus rename. Keeps an existing file's mode, else
/// uses `mode`. On Windows newlines are written as CRLF, like Python's text mode.
fn atomic_write_text(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    let mode = existing_mode(path).unwrap_or(mode);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    let data = if cfg!(windows) {
        content.replace('\n', "\r\n")
    } else {
        content.to_owned()
    };
    let res = write_tmp(&tmp, data.as_bytes(), mode).and_then(|()| fs::rename(&tmp, path));
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", path.display()));
    }
    Ok(())
}

fn load_json_or_jsonc(path: &Path) -> Result<Vec<(String, J)>, String> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let text = read_text(path)?;
    let raw = py_strip(text.strip_prefix('\u{feff}').unwrap_or(&text));
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let data = match parse_json(raw) {
        Ok(v) => v,
        Err(_) => parse_json(&strip_jsonc_comments(raw)).map_err(|e| {
            format!(
                "{}: invalid JSON ({e}); fix or move the file and rerun",
                path.display()
            )
        })?,
    };
    Ok(match data {
        J::Obj(pairs) => pairs,
        _ => Vec::new(),
    })
}

fn mcp_server_name(unified: bool) -> &'static str {
    if unified { "hd" } else { "hyperdrive" }
}

fn stale_server_name(unified: bool) -> &'static str {
    if unified { "hyperdrive" } else { "hd" }
}

fn is_mcp_bin_str(s: &str) -> bool {
    let fname = Path::new(s)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(s)
        .to_ascii_lowercase();
    fname == MCP_PLACEHOLDER || fname == "hyperdrive-mcp.exe"
}

fn has_unified_env(pairs: &[(String, J)]) -> bool {
    ["env", "environment"].into_iter().any(|k| {
        matches!(
            obj_get(pairs, k),
            Some(J::Obj(env_map)) if obj_get(env_map, "HYP_MCP_UNIFIED").is_some()
        )
    })
}

fn is_hyperdrive_mcp_entry(val: &J) -> bool {
    let J::Obj(pairs) = val else {
        return false;
    };
    if has_unified_env(pairs) {
        return true;
    }
    match obj_get(pairs, "command") {
        Some(J::Str(s)) => is_mcp_bin_str(s),
        Some(J::Arr(arr)) => matches!(arr.first(), Some(J::Str(s)) if is_mcp_bin_str(s)),
        Some(J::Obj(sub)) => {
            has_unified_env(sub)
                || matches!(obj_get(sub, "path"), Some(J::Str(s)) if is_mcp_bin_str(s))
        }
        _ => false,
    }
}

fn with_env_if_unified<'a>(
    mut pairs: Vec<(&'a str, J)>,
    env_key: &'a str,
    unified: bool,
    allow_exec: bool,
) -> J {
    if unified {
        let mut env_pairs = vec![("HYP_MCP_UNIFIED", js("1"))];
        if allow_exec {
            env_pairs.push(("HYP_MCP_ALLOW_EXEC", js("1")));
        }
        pairs.push((env_key, jobj(env_pairs)));
    }
    jobj(pairs)
}

fn upsert_json_mcp_key(
    path: &Path,
    root_key: &str,
    server_key: &str,
    stale_key: Option<&str>,
    entry: &J,
    dry_run: bool,
) -> Result<&'static str, String> {
    let mut data = load_json_or_jsonc(path)?;
    let mut servers = match obj_get(&data, root_key) {
        Some(J::Obj(pairs)) => pairs.clone(),
        _ => Vec::new(),
    };
    let mut changed = false;
    if let Some(stale) = stale_key
        && obj_get(&servers, stale).is_some_and(is_hyperdrive_mcp_entry)
    {
        servers.retain(|(k, _)| k != stale);
        changed = true;
    }
    if obj_get(&servers, server_key) != Some(entry) {
        obj_set(&mut servers, server_key, entry.clone());
        changed = true;
    }
    if !changed {
        return Ok(STATUS_ALREADY);
    }
    obj_set(&mut data, root_key, J::Obj(servers));
    if !dry_run {
        atomic_write_text(path, &(py_dumps(&J::Obj(data)) + "\n"), 0o600)?;
    }
    Ok(STATUS_UPDATED)
}

fn ensure_str_items(arr: &mut Vec<J>, items: &[&str]) -> bool {
    let mut changed = false;
    for &item in items {
        let already = arr
            .iter()
            .any(|v| matches!(v, J::Str(existing) if existing == item));
        if !already {
            arr.push(js(item));
            changed = true;
        }
    }
    changed
}

const CLAUDE_SLIM_DENY_CORE: [&str; 2] = ["Grep", "Glob"];
const CLAUDE_SLIM_DENY_UNIFIED_BLOAT: [&str; 13] = [
    "Grep",
    "Glob",
    "NotebookEdit",
    "WebFetch",
    "WebSearch",
    "CronCreate",
    "CronDelete",
    "CronList",
    "RemoteTrigger",
    "PushNotification",
    "DesignSync",
    "ScheduleWakeup",
    "Workflow",
];

fn upsert_claude_slim_settings(
    path: &Path,
    unified: bool,
    dry_run: bool,
) -> Result<&'static str, String> {
    let mut data = load_json_or_jsonc(path)?;
    let mut perms = match obj_get(&data, "permissions") {
        Some(J::Obj(pairs)) => pairs.clone(),
        _ => Vec::new(),
    };
    let mut allow = match obj_get(&perms, "allow") {
        Some(J::Arr(items)) => items.clone(),
        _ => Vec::new(),
    };
    let mut deny = match obj_get(&perms, "deny") {
        Some(J::Arr(items)) => items.clone(),
        _ => Vec::new(),
    };
    let allow_item = if unified {
        "mcp__hd__hd"
    } else {
        "mcp__hyperdrive"
    };
    let deny_items: &[&str] = if unified {
        &CLAUDE_SLIM_DENY_UNIFIED_BLOAT
    } else {
        &CLAUDE_SLIM_DENY_CORE
    };
    let c1 = ensure_str_items(&mut allow, &[allow_item]);
    let c2 = ensure_str_items(&mut deny, deny_items);
    let mut c3 = false;
    if unified {
        let mut env_pairs = match obj_get(&data, "env") {
            Some(J::Obj(pairs)) => pairs.clone(),
            _ => Vec::new(),
        };
        if obj_get(&env_pairs, "ENABLE_TOOL_SEARCH") != Some(&js("false")) {
            obj_set(&mut env_pairs, "ENABLE_TOOL_SEARCH", js("false"));
            obj_set(&mut data, "env", J::Obj(env_pairs));
            c3 = true;
        }
    }
    if !c1 && !c2 && !c3 && obj_get(&data, "permissions").is_some() {
        return Ok(STATUS_ALREADY);
    }
    obj_set(&mut perms, "allow", J::Arr(allow));
    obj_set(&mut perms, "deny", J::Arr(deny));
    obj_set(&mut data, "permissions", J::Obj(perms));
    if !dry_run {
        atomic_write_text(path, &(py_dumps(&J::Obj(data)) + "\n"), 0o600)?;
    }
    Ok(STATUS_UPDATED)
}

fn upsert_claude_eager_mcp_settings(
    path: &Path,
    unified: bool,
    dry_run: bool,
) -> Result<&'static str, String> {
    let mut data = load_json_or_jsonc(path)?;
    let mut perms = match obj_get(&data, "permissions") {
        Some(J::Obj(pairs)) => pairs.clone(),
        _ => Vec::new(),
    };
    let mut allow = match obj_get(&perms, "allow") {
        Some(J::Arr(items)) => items.clone(),
        _ => Vec::new(),
    };
    let allow_item = if unified {
        "mcp__hd__hd"
    } else {
        "mcp__hyperdrive"
    };
    let c1 = ensure_str_items(&mut allow, &[allow_item]);
    let mut env_pairs = match obj_get(&data, "env") {
        Some(J::Obj(pairs)) => pairs.clone(),
        _ => Vec::new(),
    };
    let mut c2 = false;
    if obj_get(&env_pairs, "ENABLE_TOOL_SEARCH") != Some(&js("false")) {
        obj_set(&mut env_pairs, "ENABLE_TOOL_SEARCH", js("false"));
        obj_set(&mut data, "env", J::Obj(env_pairs));
        c2 = true;
    }
    if !c1 && !c2 && obj_get(&data, "permissions").is_some() {
        return Ok(STATUS_ALREADY);
    }
    obj_set(&mut perms, "allow", J::Arr(allow));
    obj_set(&mut data, "permissions", J::Obj(perms));
    if !dry_run {
        atomic_write_text(path, &(py_dumps(&J::Obj(data)) + "\n"), 0o600)?;
    }
    Ok(STATUS_UPDATED)
}

/// Removes any legacy Wave 32-40 managed `UserPromptSubmit` echo hook (`CLAUDE_RULES_HOOK_MARKER`)
/// while preserving user-defined `UserPromptSubmit` hooks verbatim (`#143`, `#144`).
fn prune_legacy_claude_rules_hook(path: &Path, dry_run: bool) -> Result<&'static str, String> {
    if !path.is_file() {
        return Ok(STATUS_ALREADY);
    }
    let mut data = load_json_or_jsonc(path)?;
    let Some(J::Obj(mut hooks_obj)) = obj_get(&data, "hooks").cloned() else {
        return Ok(STATUS_ALREADY);
    };
    let Some(J::Arr(ups_arr)) = obj_get(&hooks_obj, "UserPromptSubmit").cloned() else {
        return Ok(STATUS_ALREADY);
    };
    let mut new_arr = Vec::with_capacity(ups_arr.len());
    let mut changed = false;
    for entry in ups_arr {
        if let J::Obj(mut ep) = entry {
            if let Some(J::Arr(inners)) = obj_get(&ep, "hooks").cloned() {
                let before_n = inners.len();
                let kept: Vec<J> = inners
                    .into_iter()
                    .filter(|h| {
                        let J::Obj(hp) = h else {
                            return true;
                        };
                        !matches!(
                            obj_get(hp, "command"),
                            Some(J::Str(cmd)) if cmd.contains(CLAUDE_RULES_HOOK_MARKER)
                        )
                    })
                    .collect();
                if kept.len() != before_n {
                    changed = true;
                }
                if !kept.is_empty() {
                    obj_set(&mut ep, "hooks", J::Arr(kept));
                    new_arr.push(J::Obj(ep));
                }
            } else {
                new_arr.push(J::Obj(ep));
            }
        } else {
            new_arr.push(entry);
        }
    }
    if !changed {
        return Ok(STATUS_ALREADY);
    }
    if new_arr.is_empty() {
        hooks_obj.retain(|(k, _)| k != "UserPromptSubmit");
    } else {
        obj_set(&mut hooks_obj, "UserPromptSubmit", J::Arr(new_arr));
    }
    if hooks_obj.is_empty() {
        data.retain(|(k, _)| k != "hooks");
    } else {
        obj_set(&mut data, "hooks", J::Obj(hooks_obj));
    }
    if !dry_run {
        atomic_write_text(path, &(py_dumps(&J::Obj(data)) + "\n"), 0o600)?;
    }
    Ok(STATUS_UPDATED)
}

fn claude_pretooluse_hook_cmd(hyp_bin: Option<&Path>) -> String {
    match hyp_bin {
        Some(p) => {
            let raw = p.to_string_lossy();
            if cfg!(windows) || raw.contains('\\') || raw.to_ascii_lowercase().ends_with(".exe") {
                format!("\"{raw}\" --claude-hook")
            } else {
                let esc = raw.replace('\\', "\\\\").replace('"', "\\\"");
                format!(
                    "command -v hyp >/dev/null 2>&1 && exec hyp --claude-hook || exec \"{esc}\" --claude-hook"
                )
            }
        }
        None => "hyp --claude-hook".to_owned(),
    }
}

fn upsert_claude_hook_event(
    hooks_obj: &mut Vec<(String, J)>,
    event_key: &str,
    matcher: &str,
    cmd: &str,
    timeout: &str,
) -> bool {
    let mut arr = match obj_get(hooks_obj, event_key) {
        Some(J::Arr(items)) => items.clone(),
        _ => Vec::new(),
    };
    let desired_inner = jobj(vec![
        ("type", js("command")),
        ("command", js(cmd)),
        ("timeout", J::Num(timeout.into())),
    ]);
    let desired_entry = jobj(vec![
        ("matcher", js(matcher)),
        ("hooks", J::Arr(vec![desired_inner])),
    ]);

    let existing_idx = arr.iter().position(|entry| {
        let J::Obj(ep) = entry else {
            return false;
        };
        let Some(J::Arr(inners)) = obj_get(ep, "hooks") else {
            return false;
        };
        inners.iter().any(|h| {
            let J::Obj(hp) = h else {
                return false;
            };
            matches!(
                obj_get(hp, "command"),
                Some(J::Str(c)) if c.contains(CLAUDE_PRETOOLUSE_HOOK_MARKER)
            )
        })
    });

    if let Some(idx) = existing_idx {
        if arr[idx] == desired_entry {
            return false;
        }
        arr[idx] = desired_entry;
    } else {
        arr.push(desired_entry);
    }
    obj_set(hooks_obj, event_key, J::Arr(arr));
    true
}

fn upsert_claude_pretooluse_hook(
    path: &Path,
    hyp_bin: Option<&Path>,
    dry_run: bool,
) -> Result<&'static str, String> {
    let mut data = load_json_or_jsonc(path)?;
    let mut hooks_obj = match obj_get(&data, "hooks") {
        Some(J::Obj(pairs)) => pairs.clone(),
        _ => Vec::new(),
    };
    let cmd = claude_pretooluse_hook_cmd(hyp_bin);
    let pre_changed =
        upsert_claude_hook_event(&mut hooks_obj, "PreToolUse", "Grep|Glob", &cmd, "10");
    let post_changed = upsert_claude_hook_event(
        &mut hooks_obj,
        "PostToolUse",
        "Bash|TaskOutput|Read",
        &cmd,
        "5",
    );
    if !pre_changed && !post_changed {
        return Ok(STATUS_ALREADY);
    }

    obj_set(&mut data, "hooks", J::Obj(hooks_obj));
    if !dry_run {
        atomic_write_text(path, &(py_dumps(&J::Obj(data)) + "\n"), 0o600)?;
    }
    Ok(STATUS_UPDATED)
}

fn upsert_agy_hooks_json(
    path: &Path,
    hyp_bin: Option<&Path>,
    dry_run: bool,
) -> Result<&'static str, String> {
    let mut data = load_json_or_jsonc(path)?;
    let cmd = claude_pretooluse_hook_cmd(hyp_bin);
    let desired_inner = jobj(vec![
        ("type", js("command")),
        ("command", js(&cmd)),
        ("timeout", J::Num("5".into())),
    ]);
    let desired_group = jobj(vec![
        ("matcher", js("run_command|read_file")),
        ("hooks", J::Arr(vec![desired_inner])),
    ]);
    let desired_entry = jobj(vec![("PostToolUse", J::Arr(vec![desired_group]))]);
    if obj_get(&data, "hyperdrive") == Some(&desired_entry) {
        return Ok(STATUS_ALREADY);
    }
    obj_set(&mut data, "hyperdrive", desired_entry);
    if !dry_run {
        atomic_write_text(path, &(py_dumps(&J::Obj(data)) + "\n"), 0o600)?;
    }
    Ok(STATUS_UPDATED)
}

fn remove_agy_hooks_json(path: &Path, dry_run: bool) -> Result<&'static str, String> {
    if !path.is_file() {
        return Ok(STATUS_CLEAN);
    }
    let mut data = load_json_or_jsonc(path)?;
    let before = data.len();
    data.retain(|(k, _)| k != "hyperdrive");
    if data.len() == before {
        return Ok(STATUS_CLEAN);
    }
    if !dry_run {
        if data.is_empty() {
            let _ = fs::remove_file(path);
        } else {
            atomic_write_text(path, &(py_dumps(&J::Obj(data)) + "\n"), 0o600)?;
        }
    }
    Ok(STATUS_REVERTED)
}

/// Returns `true` if `stripped` is a nested sub-table header under `[[hooks.<event>]]`
/// (such as `[[hooks.PreToolUse.hooks]]` or `[hooks.PostToolUse.env]`).
fn is_grok_hook_subtable(stripped: &str, event: &str) -> bool {
    let arr_prefix = format!("[[hooks.{event}.");
    let tbl_prefix = format!("[hooks.{event}.");
    stripped.starts_with(&arr_prefix) || stripped.starts_with(&tbl_prefix)
}

fn grok_pretooluse_hook_block(hyp_bin: Option<&Path>) -> String {
    let cmd_toml = py_json_str(&claude_pretooluse_hook_cmd(hyp_bin));
    format!(
        "[[hooks.PreToolUse]]\nmatcher = \"Grep|Glob|grep|glob\"\n[[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = {cmd_toml}\ntimeout = 10\n"
    )
}

fn grok_posttooluse_hook_block(hyp_bin: Option<&Path>) -> String {
    let cmd_toml = py_json_str(&claude_pretooluse_hook_cmd(hyp_bin));
    format!(
        "[[hooks.PostToolUse]]\nmatcher = \"run_terminal_command|Bash|bash|TaskOutput|get_command_or_subagent_output|ListDir|list_dir|Read|read_file\"\n[[hooks.PostToolUse.hooks]]\ntype = \"command\"\ncommand = {cmd_toml}\ntimeout = 5\n"
    )
}

fn upsert_toml_grok_hook_event(raw: &str, event: &str, desired: &str) -> String {
    let header = format!("[[hooks.{event}]]");
    if raw.contains(CLAUDE_PRETOOLUSE_HOOK_MARKER) && raw.contains(&header) {
        let lines = py_splitlines_keepends(raw);
        let mut out = String::with_capacity(raw.len() + desired.len());
        let mut replaced = false;
        let mut i = 0usize;
        while i < lines.len() {
            if py_strip(lines[i]) == header {
                let start = i;
                i += 1;
                while i < lines.len() {
                    let s = py_strip(lines[i]);
                    if s.starts_with('[') && !is_grok_hook_subtable(s, event) {
                        break;
                    }
                    i += 1;
                }
                let block: String = lines[start..i].concat();
                if block.contains(CLAUDE_PRETOOLUSE_HOOK_MARKER) {
                    if !replaced {
                        out.push_str(desired);
                        if i < lines.len() && !out.ends_with("\n\n") && !lines[i].starts_with('\n')
                        {
                            out.push('\n');
                        }
                        replaced = true;
                    }
                    continue;
                }
                out.push_str(&block);
                continue;
            }
            out.push_str(lines[i]);
            i += 1;
        }
        if replaced {
            return out;
        }
    }

    let sep = if raw.is_empty() || raw.ends_with("\n\n") {
        ""
    } else if raw.ends_with('\n') {
        "\n"
    } else {
        "\n\n"
    };
    format!("{raw}{sep}{desired}")
}

/// Removes only Hyperdrive's managed `[[hooks.PreToolUse]]` and `[[hooks.PostToolUse]]` entries
/// (`--claude-hook`) from Grok's `config.toml`, preserving all user-defined hooks and TOML keys.
fn remove_toml_grok_pretooluse_hook_text(raw: &str) -> String {
    if !raw.contains(CLAUDE_PRETOOLUSE_HOOK_MARKER) {
        return raw.to_owned();
    }
    let lines = py_splitlines_keepends(raw);
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < lines.len() {
        let stripped = py_strip(lines[i]);
        let matched_event = if stripped == "[[hooks.PreToolUse]]" {
            Some("PreToolUse")
        } else if stripped == "[[hooks.PostToolUse]]" {
            Some("PostToolUse")
        } else {
            None
        };
        if let Some(ev) = matched_event {
            let start = i;
            i += 1;
            while i < lines.len() {
                let s = py_strip(lines[i]);
                if s.starts_with('[') && !is_grok_hook_subtable(s, ev) {
                    break;
                }
                i += 1;
            }
            let block: String = lines[start..i].concat();
            if !block.contains(CLAUDE_PRETOOLUSE_HOOK_MARKER) {
                out.push_str(&block);
            }
            continue;
        }
        out.push_str(lines[i]);
        i += 1;
    }
    out
}

/// Idempotently upserts Hyperdrive's `[[hooks.PreToolUse]]` (`Grep|Glob|grep|glob`) and
/// `[[hooks.PostToolUse]]` (`run_terminal_command|Bash|bash|TaskOutput|ListDir|list_dir|Read|read_file`)
/// into `~/.grok/config.toml`, preserving all user keys and hooks (`#153`, `#158`, `#159`).
fn upsert_grok_pretooluse_hook(
    path: &Path,
    hyp_bin: Option<&Path>,
    dry_run: bool,
) -> Result<&'static str, String> {
    let existing = if path.is_file() {
        read_text(path)?
    } else {
        String::new()
    };
    let after_pre = upsert_toml_grok_hook_event(
        &existing,
        "PreToolUse",
        &grok_pretooluse_hook_block(hyp_bin),
    );
    let after_both = upsert_toml_grok_hook_event(
        &after_pre,
        "PostToolUse",
        &grok_posttooluse_hook_block(hyp_bin),
    );
    if after_both == existing {
        return Ok(STATUS_ALREADY);
    }
    if !dry_run {
        atomic_write_text(path, &after_both, 0o600)?;
    }
    Ok(STATUS_UPDATED)
}

fn remove_grok_pretooluse_hook(path: &Path, dry_run: bool) -> Result<&'static str, String> {
    if !path.is_file() {
        return Ok(STATUS_CLEAN);
    }
    let existing = read_text(path)?;
    let work = remove_toml_grok_pretooluse_hook_text(&existing);
    if work == existing {
        return Ok(STATUS_CLEAN);
    }
    let cleaned = tidy_blank_runs_and_eof(&work);
    if !dry_run {
        if cleaned.is_empty() {
            fs::remove_file(path).map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
        } else {
            atomic_write_text(path, &cleaned, 0o600)?;
        }
    }
    Ok(STATUS_REVERTED)
}

/// Emulates `re.search(r"(?m)^" + re.escape(literal) + r"\s*$", text)` and returns `m.end()`.
fn find_line_pattern(text: &str, literal: &str) -> Option<usize> {
    let mut start = 0usize;
    loop {
        if text[start..].starts_with(literal) {
            let after = start + literal.len();
            let mut last_nl = None;
            let mut reached_eof = true;
            for (off, c) in text[after..].char_indices() {
                if !py_isspace(c) {
                    reached_eof = false;
                    break;
                }
                if c == '\n' {
                    last_nl = Some(after + off);
                }
            }
            // `\s*` is greedy, so the match ends at the last `$` position inside the run.
            if reached_eof {
                return Some(text.len());
            }
            if let Some(p) = last_nl {
                return Some(p);
            }
        }
        start += text[start..].find('\n')? + 1;
    }
}

/// `str.splitlines(keepends=True)`.
fn py_splitlines_keepends(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut it = s.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        let end = match c {
            '\r' => {
                if let Some(&(_, '\n')) = it.peek() {
                    it.next();
                    i + 2
                } else {
                    i + 1
                }
            }
            '\n' | '\u{b}' | '\u{c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}'
            | '\u{2029}' => i + c.len_utf8(),
            _ => continue,
        };
        out.push(&s[start..end]);
        start = end;
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

fn upsert_toml_mcp(
    path: &Path,
    section_header: &str,
    block_lines: &[String],
    dry_run: bool,
) -> Result<&'static str, String> {
    let existing = if path.is_file() {
        read_text(path)?
    } else {
        String::new()
    };
    let mut new_block = section_header.to_owned();
    for line in block_lines {
        new_block.push('\n');
        new_block.push_str(line);
    }
    new_block.push('\n');

    if find_line_pattern(&existing, section_header).is_some() {
        // Replace the existing section up to the next `[...]` line.
        let lines = py_splitlines_keepends(&existing);
        let mut out = String::with_capacity(existing.len() + new_block.len());
        let mut replaced = false;
        let mut i = 0;
        while i < lines.len() {
            if py_strip(lines[i]) == section_header {
                out.push_str(&new_block);
                replaced = true;
                i += 1;
                while i < lines.len() && !lines[i].trim_start_matches(py_isspace).starts_with('[') {
                    i += 1;
                }
                continue;
            }
            out.push_str(lines[i]);
            i += 1;
        }
        if out == existing {
            return Ok(STATUS_ALREADY);
        }
        if !dry_run {
            atomic_write_text(path, &out, 0o600)?;
        }
        return Ok(if replaced {
            STATUS_UPDATED
        } else {
            STATUS_ALREADY
        });
    }

    let sep = if existing.is_empty() || existing.ends_with("\n\n") {
        ""
    } else if existing.ends_with('\n') {
        "\n"
    } else {
        "\n\n"
    };
    if !dry_run {
        atomic_write_text(path, &format!("{existing}{sep}{new_block}"), 0o600)?;
    }
    Ok(STATUS_UPDATED)
}

fn remove_toml_section(text: &str, section_header: &str, only_if_hyperdrive: bool) -> String {
    if find_line_pattern(text, section_header).is_none() {
        return text.to_owned();
    }
    let lines = py_splitlines_keepends(text);
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < lines.len() {
        if py_strip(lines[i]) == section_header {
            let start = i;
            i += 1;
            while i < lines.len() && !lines[i].trim_start_matches(py_isspace).starts_with('[') {
                i += 1;
            }
            let block: String = lines[start..i].concat();
            if only_if_hyperdrive
                && !block.contains(MCP_PLACEHOLDER)
                && !block.contains("HYP_MCP_UNIFIED")
            {
                out.push_str(&block);
            }
            continue;
        }
        out.push_str(lines[i]);
        i += 1;
    }
    out
}

fn upsert_toml_mcp_mode(
    path: &Path,
    block_lines: &[String],
    unified: bool,
    allow_exec: bool,
    dry_run: bool,
) -> Result<&'static str, String> {
    if !unified {
        let existing = if path.is_file() {
            read_text(path)?
        } else {
            String::new()
        };
        let cleaned = remove_toml_section(
            &remove_toml_section(&existing, "[mcp_servers.hd.env]", false),
            "[mcp_servers.hd]",
            true,
        );
        if cleaned != existing {
            if !dry_run {
                atomic_write_text(path, &cleaned, 0o600)?;
            }
            let _ = upsert_toml_mcp(path, "[mcp_servers.hyperdrive]", block_lines, dry_run)?;
            return Ok(STATUS_UPDATED);
        }
        return upsert_toml_mcp(path, "[mcp_servers.hyperdrive]", block_lines, dry_run);
    }

    let existing = if path.is_file() {
        read_text(path)?
    } else {
        String::new()
    };
    let mut new_block = String::from("[mcp_servers.hd]\n");
    for line in block_lines {
        new_block.push_str(line);
        new_block.push('\n');
    }
    new_block.push_str("\n[mcp_servers.hd.env]\nHYP_MCP_UNIFIED = \"1\"\n");
    if allow_exec {
        new_block.push_str("HYP_MCP_ALLOW_EXEC = \"1\"\n");
    }

    let mut work = remove_toml_section(&existing, "[mcp_servers.hd.env]", false);
    work = remove_toml_section(&work, "[mcp_servers.hyperdrive.env]", false);

    let replace_header = if find_line_pattern(&work, "[mcp_servers.hd]").is_some() {
        Some("[mcp_servers.hd]")
    } else if find_line_pattern(&work, "[mcp_servers.hyperdrive]").is_some() {
        Some("[mcp_servers.hyperdrive]")
    } else {
        None
    };

    let updated = if let Some(hdr) = replace_header {
        let lines = py_splitlines_keepends(&work);
        let mut out = String::with_capacity(work.len() + new_block.len());
        let mut i = 0usize;
        let mut replaced = false;
        while i < lines.len() {
            if py_strip(lines[i]) == hdr {
                let start = i;
                i += 1;
                while i < lines.len() && !lines[i].trim_start_matches(py_isspace).starts_with('[') {
                    i += 1;
                }
                let old_block: String = lines[start..i].concat();
                if hdr == "[mcp_servers.hyperdrive]"
                    && !old_block.contains(MCP_PLACEHOLDER)
                    && !old_block.contains("HYP_MCP_UNIFIED")
                {
                    out.push_str(&old_block);
                } else {
                    out.push_str(&new_block);
                    replaced = true;
                }
                continue;
            }
            out.push_str(lines[i]);
            i += 1;
        }
        if !replaced {
            let trimmed = out.trim_end_matches('\n');
            if trimmed.is_empty() {
                new_block
            } else {
                format!("{trimmed}\n\n{new_block}")
            }
        } else {
            out
        }
    } else {
        let trimmed = work.trim_end_matches('\n');
        if trimmed.is_empty() {
            new_block
        } else {
            format!("{trimmed}\n\n{new_block}")
        }
    };

    if updated == existing {
        return Ok(STATUS_ALREADY);
    }
    if !dry_run {
        atomic_write_text(path, &updated, 0o600)?;
    }
    Ok(STATUS_UPDATED)
}

/// Inserts `block` on the line after a `(?m)^<key>:\s*$` match, else appends `<key>:` + block.
fn yaml_insert_under(raw: &str, key_line: &str, block: &str, empty_sep: &str) -> String {
    if let Some(pos) = find_line_pattern(raw, key_line) {
        let insert_at = match raw[pos..].find('\n') {
            Some(off) => pos + off + 1,
            None => pos,
        };
        // The key sits on the last line without a newline: start the block on a new line.
        let lead = if insert_at == raw.len() && !raw.ends_with('\n') {
            "\n"
        } else {
            ""
        };
        format!("{}{lead}{block}{}", &raw[..insert_at], &raw[insert_at..])
    } else {
        let sep = if raw.is_empty() {
            empty_sep
        } else if raw.ends_with('\n') {
            "\n"
        } else {
            "\n\n"
        };
        format!("{raw}{sep}{key_line}\n{block}")
    }
}

fn remove_yaml_server_block(raw: &str, key_line: &str, only_if_hyperdrive: bool) -> String {
    if find_line_pattern(raw, key_line).is_none() {
        return raw.to_owned();
    }
    let lines = py_splitlines_keepends(raw);
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < lines.len() {
        if lines[i].trim_end_matches(['\r', '\n', ' ', '\t']) == key_line {
            let start = i;
            i += 1;
            while i < lines.len() {
                let l = lines[i];
                let trimmed = l.trim();
                if !trimmed.is_empty() && !l.starts_with("    ") {
                    break;
                }
                i += 1;
            }
            let block: String = lines[start..i].concat();
            if only_if_hyperdrive
                && !block.contains(MCP_PLACEHOLDER)
                && !block.contains("HYP_MCP_UNIFIED")
            {
                out.push_str(&block);
            }
            continue;
        }
        out.push_str(lines[i]);
        i += 1;
    }
    out
}

fn upsert_yaml_mcp_hermes_mode(
    path: &Path,
    mcp_bin: &str,
    unified: bool,
    allow_exec: bool,
    dry_run: bool,
) -> Result<&'static str, String> {
    let key_name = mcp_server_name(unified);
    let key_line = format!("  {key_name}:");
    let stale_line = format!("  {}:", stale_server_name(unified));
    let block = if unified {
        let exec_line = if allow_exec {
            "      HYP_MCP_ALLOW_EXEC: \"1\"\n"
        } else {
            ""
        };
        format!(
            "  hd:\n    command: {mcp_bin}\n    args:\n      - --stdio\n    env:\n      HYP_MCP_UNIFIED: \"1\"\n{exec_line}    enabled: true\n"
        )
    } else {
        format!(
            "  hyperdrive:\n    command: {mcp_bin}\n    args:\n      - --stdio\n    enabled: true\n"
        )
    };
    if !path.is_file() {
        if !dry_run {
            atomic_write_text(path, &format!("mcp_servers:\n{block}"), 0o600)?;
        }
        return Ok(STATUS_UPDATED);
    }
    let existing = read_text(path)?;
    let work = remove_yaml_server_block(&existing, &stale_line, true);
    let cleaned = if find_line_pattern(&work, &key_line).is_some() {
        if !unified && work == existing {
            return Ok(STATUS_ALREADY);
        }
        let stripped = remove_yaml_server_block(&work, &key_line, false);
        yaml_insert_under(&stripped, "mcp_servers:", &block, "\n\n")
    } else {
        yaml_insert_under(&work, "mcp_servers:", &block, "\n\n")
    };
    if cleaned == existing {
        return Ok(STATUS_ALREADY);
    }
    if !dry_run {
        atomic_write_text(path, &cleaned, 0o600)?;
    }
    Ok(STATUS_UPDATED)
}

fn upsert_yaml_goose_mode(
    path: &Path,
    mcp_bin: &str,
    unified: bool,
    allow_exec: bool,
    dry_run: bool,
) -> Result<&'static str, String> {
    let existing = if path.is_file() {
        read_text(path)?
    } else {
        String::new()
    };
    let key_name = mcp_server_name(unified);
    let key_line = format!("  {key_name}:");
    let stale_line = format!("  {}:", stale_server_name(unified));
    if !unified
        && find_line_pattern(&existing, "  hyperdrive:").is_some()
        && find_line_pattern(&existing, "  hd:").is_none()
    {
        return Ok(STATUS_ALREADY);
    }
    let block = if unified {
        let exec_line = if allow_exec {
            "      HYP_MCP_ALLOW_EXEC: \"1\"\n"
        } else {
            ""
        };
        format!(
            "  hd:\n    name: hd\n    type: stdio\n    enabled: true\n    cmd: {mcp_bin}\n    args:\n      - --stdio\n    envs:\n      HYP_MCP_UNIFIED: \"1\"\n{exec_line}"
        )
    } else {
        format!(
            "  hyperdrive:\n    name: hyperdrive\n    type: stdio\n    enabled: true\n    cmd: {mcp_bin}\n    args:\n      - --stdio\n"
        )
    };
    let work = remove_yaml_server_block(&existing, &stale_line, true);
    let updated = if find_line_pattern(&work, &key_line).is_some() {
        let stripped = remove_yaml_server_block(&work, &key_line, false);
        yaml_insert_under(&stripped, "extensions:", &block, "")
    } else {
        yaml_insert_under(&work, "extensions:", &block, "")
    };
    if updated == existing {
        return Ok(STATUS_ALREADY);
    }
    if !dry_run {
        atomic_write_text(path, &updated, 0o600)?;
    }
    Ok(STATUS_UPDATED)
}

const TS_HEAD: &str = r#"// Managed by Hyperdrive (`hyp setup --agents`).
// Exposes native `hyp_grep` and `hyp_find` tools in Pi / Oh-My-Pi (`omp`).
// @ts-nocheck
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const HYP_BIN = process.env.HYP_BIN || "#;

const TS_TAIL: &str = r#";

export default function hyperdriveExtension(pi) {
  if (!pi || typeof pi.registerTool !== "function") return;
  const z = pi.zod;
  if (!z) return;

  pi.registerTool({
    name: "hyp_grep",
    label: "Hyperdrive Grep",
    description: "Sub-25ms indexed content search via Hyperdrive (Tier 2 .hdtri + secret redaction). Prefer over grep/rg.",
    parameters: z.object({
      pattern: z.string().describe("Literal or regex pattern to search"),
      path: z.string().optional().describe("Directory or file path (defaults to workspace cwd)"),
      regex: z.boolean().optional().describe("Treat pattern as regular expression (-E)"),
      hidden: z.boolean().optional().describe("Include non-secret hidden files (-.)"),
      ext: z.string().optional().describe("Filter by file extension (e.g. rs, ts, py)"),
    }),
    async execute(_id, params, _onUpdate, ctx) {
      const args = ["g", "-a"];
      if (params.regex) args.push("-E");
      if (params.hidden) args.push("-.");
      if (params.ext) args.push("--ext", params.ext);
      args.push("--", params.pattern);
      args.push(params.path || ctx?.cwd || process.cwd());
      try {
        const { stdout, stderr } = await execFileAsync(HYP_BIN, args, { maxBuffer: 4 * 1024 * 1024 });
        return { content: [{ type: "text", text: stdout || stderr || "No matches." }] };
      } catch (err) {
        const out = err?.stdout || err?.stderr || String(err);
        return { content: [{ type: "text", text: out }] };
      }
    },
  });

  pi.registerTool({
    name: "hyp_find",
    label: "Hyperdrive Find",
    description: "Instant sub-millisecond indexed filename/path search via Hyperdrive. Prefer over find/glob.",
    parameters: z.object({
      query: z.string().describe("Filename substring or glob query"),
      path: z.string().optional().describe("Optional scope directory"),
      limit: z.number().optional().describe("Max results (default 40)"),
    }),
    async execute(_id, params, _onUpdate, ctx) {
      const args = ["-N", String(params.limit || 40), params.query];
      if (params.path) args.push(params.path);
      else if (ctx?.cwd) args.push(ctx.cwd);
      try {
        const { stdout, stderr } = await execFileAsync(HYP_BIN, args, { maxBuffer: 4 * 1024 * 1024 });
        return { content: [{ type: "text", text: stdout || stderr || "No files matched." }] };
      } catch (err) {
        const out = err?.stdout || err?.stderr || String(err);
        return { content: [{ type: "text", text: out }] };
      }
    },
  });
}
"#;

/// The Pi / Oh-My-Pi extension exposing `hyp_grep` and `hyp_find`.
fn build_pi_extension_ts(hyp_bin: &str) -> String {
    format!("{TS_HEAD}{}{TS_TAIL}", py_json_str(hyp_bin))
}

/// Writes the extension when missing or different. Returns true when it was (or would be) written.
fn upsert_ts_extension(path: &Path, hyp_bin: &str, dry_run: bool) -> Result<bool, String> {
    let src = build_pi_extension_ts(hyp_bin);
    if path.is_file() && read_text(path)? == src {
        return Ok(false);
    }
    if !dry_run {
        atomic_write_text(path, &src, 0o644)?;
    }
    Ok(true)
}

/// `raw` with the managed `hyp` card inserted or refreshed; `None` when it is already current.
#[cfg(test)]
fn upsert_rules_text(raw: &str) -> Option<String> {
    upsert_rules_text_with(raw, HYP_RULES_BLOCK)
}

fn upsert_rules_text_with(raw: &str, block: &str) -> Option<String> {
    let new = if let Some(s) = raw.find(HYP_RULES_START)
        && let Some(e_rel) = raw[s..].find(HYP_RULES_END)
    {
        let mut end = s + e_rel + HYP_RULES_END.len();
        if raw[end..].starts_with("\r\n") {
            end += 2;
        } else if raw[end..].starts_with('\n') {
            end += 1;
        }
        format!("{}{block}{}", &raw[..s], &raw[end..])
    } else if raw.is_empty() {
        block.to_owned()
    } else if raw.ends_with("\n\n") {
        format!("{raw}{block}")
    } else if raw.ends_with('\n') {
        format!("{raw}\n{block}")
    } else {
        format!("{raw}\n\n{block}")
    };
    (new != raw).then_some(new)
}

/// Upserts `block` into `path`, writing through a symlink so a shared rules file stays one file.
fn upsert_rules_file_with(path: &Path, block: &str, dry_run: bool) -> Result<&'static str, String> {
    let raw = if path.is_file() {
        read_text(path)?
    } else {
        String::new()
    };
    let Some(new) = upsert_rules_text_with(&raw, block) else {
        return Ok(STATUS_ALREADY);
    };
    if !dry_run {
        let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        atomic_write_text(&target, &new, 0o644)?;
    }
    Ok(STATUS_UPDATED)
}

// ---------------------------------------------------------------------------------------------
// Agents
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentResult {
    pub agent: String,
    pub detected: bool,
    pub status: &'static str,
    pub targets: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SetupSummary {
    pub hyp_bin: String,
    pub mcp_bin: String,
    pub dry_run: bool,
    pub mcp_unified: bool,
    pub slim_tools: bool,
    pub eager_mcp: bool,
    pub results: Vec<AgentResult>,
    /// Instruction files that got the `hyp` card (`--rules`).
    pub rules: Vec<AgentResult>,
}

impl SetupSummary {
    pub fn configured_count(&self) -> usize {
        self.results
            .iter()
            .filter(|r| r.status == STATUS_UPDATED || r.status == STATUS_ALREADY)
            .count()
    }

    fn to_json(&self) -> J {
        let as_json = |list: &[AgentResult]| -> Vec<J> {
            list.iter()
                .map(|r| {
                    jobj(vec![
                        ("agent", js(&r.agent)),
                        ("detected", J::Bool(r.detected)),
                        ("status", js(r.status)),
                        ("targets", J::Arr(r.targets.iter().map(|t| js(t)).collect())),
                    ])
                })
                .collect()
        };
        let results = as_json(&self.results);
        let mut pairs = vec![
            ("hyp_bin", js(&self.hyp_bin)),
            ("hyperdrive_mcp_bin", js(&self.mcp_bin)),
            ("dry_run", J::Bool(self.dry_run)),
        ];
        if self.mcp_unified {
            pairs.push(("mcp_unified", J::Bool(true)));
        }
        if self.slim_tools {
            pairs.push(("slim_tools", J::Bool(true)));
        }
        if self.eager_mcp {
            pairs.push(("eager_mcp", J::Bool(true)));
        }
        pairs.extend([
            (
                "supported_agents_total",
                J::Num(self.results.len().to_string()),
            ),
            (
                "configured_agents_count",
                J::Num(self.configured_count().to_string()),
            ),
            ("results", J::Arr(results)),
        ]);
        if !self.rules.is_empty() {
            pairs.push(("rules", J::Arr(as_json(&self.rules))));
        }
        jobj(pairs)
    }
}

fn pstr(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

struct Run<'a> {
    env: &'a SetupEnv,
    all: bool,
    dry: bool,
    unified: bool,
    allow_exec: bool,
    selected: HashSet<String>,
    results: Vec<AgentResult>,
}

impl Run<'_> {
    fn should_run(&self, slug: &str, detected: bool) -> bool {
        if !self.selected.is_empty() {
            return self.selected.contains(slug);
        }
        self.all || detected
    }

    fn record(&mut self, agent: &str, detected: bool, status: &'static str, targets: &[&Path]) {
        self.results.push(AgentResult {
            agent: agent.to_owned(),
            detected,
            status,
            targets: targets.iter().map(|p| pstr(p)).collect(),
        });
    }

    /// A single JSON target under `mcpServers`-like `root_key`.
    fn json_agent(
        &mut self,
        slug: &str,
        detected: bool,
        path: &Path,
        root_key: &str,
        entry: &J,
    ) -> Result<(), String> {
        if self.should_run(slug, detected) {
            let st = upsert_json_mcp_key(
                path,
                root_key,
                mcp_server_name(self.unified),
                Some(stale_server_name(self.unified)),
                entry,
                self.dry,
            )?;
            self.record(slug, detected, st, &[path]);
        } else {
            self.record(slug, false, STATUS_SKIPPED, &[path]);
        }
        Ok(())
    }

    fn toml_agent(
        &mut self,
        slug: &str,
        detected: bool,
        path: &Path,
        lines: &[String],
    ) -> Result<(), String> {
        if self.should_run(slug, detected) {
            let st = upsert_toml_mcp_mode(path, lines, self.unified, self.allow_exec, self.dry)?;
            self.record(slug, detected, st, &[path]);
        } else {
            self.record(slug, false, STATUS_SKIPPED, &[path]);
        }
        Ok(())
    }

    /// Pi and Oh-My-Pi: `mcp.json` plus the `.ts` extension when `hyp` is known.
    fn pi_agent(
        &mut self,
        name: &str,
        run: bool,
        detected: bool,
        mcp: &Path,
        ext: &Path,
    ) -> Result<(), String> {
        if !run {
            self.record(name, false, STATUS_SKIPPED, &[mcp]);
            return Ok(());
        }
        let entry = with_env_if_unified(
            vec![
                ("type", js("stdio")),
                ("command", js(&self.env.mcp_bin)),
                ("args", J::Arr(vec![js("--stdio")])),
                ("enabled", J::Bool(true)),
            ],
            "env",
            self.unified,
            self.allow_exec,
        );
        let mut st = upsert_json_mcp_key(
            mcp,
            "mcpServers",
            mcp_server_name(self.unified),
            Some(stale_server_name(self.unified)),
            &entry,
            self.dry,
        )?;
        let mut targets = vec![mcp];
        if !self.env.hyp_bin.is_empty() {
            if upsert_ts_extension(ext, &self.env.hyp_bin, self.dry)? {
                st = STATUS_UPDATED;
            }
            targets.push(ext);
        }
        self.record(name, detected, st, &targets);
        Ok(())
    }
}

fn vscode_global_storage_roots(env: &SetupEnv) -> Vec<PathBuf> {
    let (base, apps): (PathBuf, &[&str]) = match env.os {
        HostOs::MacOs => (
            env.home.join("Library").join("Application Support"),
            &["Code", "Code - Insiders", "Cursor", "VSCodium", "Windsurf"],
        ),
        HostOs::Windows => match env.var("APPDATA") {
            Some(appdata) => (PathBuf::from(appdata), &["Code", "Cursor", "Windsurf"]),
            None => return Vec::new(),
        },
        HostOs::Other => (
            env.xdg_config.clone(),
            &["Code", "Code - Insiders", "Cursor", "VSCodium", "Windsurf"],
        ),
    };
    apps.iter()
        .map(|app| base.join(app).join("User").join("globalStorage"))
        .filter(|p| p.is_dir())
        .collect()
}

fn claude_desktop_config_path(env: &SetupEnv) -> PathBuf {
    let dir = match env.os {
        HostOs::MacOs => env.home.join("Library").join("Application Support"),
        HostOs::Windows => env.dir_var("APPDATA", env.home.join("AppData").join("Roaming")),
        HostOs::Other => env.xdg_config.clone(),
    };
    dir.join("Claude").join("claude_desktop_config.json")
}

/// Configures every selected agent. Pure apart from the filesystem under the paths in `env`.
pub fn setup_with_env(env: &SetupEnv, opts: &SetupOpts) -> Result<SetupSummary, String> {
    let home = env.home.as_path();
    let xdg = env.xdg_config.as_path();
    let mcp = env.mcp_bin.as_str();
    let srv_key = mcp_server_name(opts.mcp_unified);
    let stale_key = stale_server_name(opts.mcp_unified);
    let allow_exec = opts.mcp_unified && !opts.no_exec;
    let mut r = Run {
        env,
        all: opts.all,
        dry: opts.dry_run,
        unified: opts.mcp_unified,
        allow_exec,
        selected: opts.agents.iter().map(|a| a.to_ascii_lowercase()).collect(),
        results: Vec::new(),
    };
    let args_stdio = || J::Arr(vec![js("--stdio")]);
    let stdio_std = with_env_if_unified(
        vec![("command", js(mcp)), ("args", args_stdio())],
        "env",
        opts.mcp_unified,
        allow_exec,
    );
    let stdio_typed = with_env_if_unified(
        vec![
            ("type", js("stdio")),
            ("command", js(mcp)),
            ("args", args_stdio()),
        ],
        "env",
        opts.mcp_unified,
        allow_exec,
    );

    // 1. Claude Code
    let c_dir = env.dir_var("CLAUDE_CONFIG_DIR", home.join(".claude"));
    let c_json = home.join(".claude.json");
    let det = env.has_bin("claude") || c_dir.is_dir() || c_json.is_file();
    let claude_no_mcp = opts.no_mcp
        || std::env::var("HYP_NO_MCP")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"));
    if r.should_run("claude", det) {
        let mut st = if claude_no_mcp {
            if remove_json_mcp_keys(&c_json, "mcpServers", false, r.dry)? == STATUS_REVERTED {
                STATUS_UPDATED
            } else {
                STATUS_ALREADY
            }
        } else {
            upsert_json_mcp_key(
                &c_json,
                "mcpServers",
                srv_key,
                Some(stale_key),
                &stdio_typed,
                r.dry,
            )?
        };
        let c_settings = c_dir.join("settings.json");
        let mut targets = vec![c_json.as_path()];
        if opts.slim_tools {
            if upsert_claude_slim_settings(&c_settings, opts.mcp_unified, r.dry)? == STATUS_UPDATED
            {
                st = STATUS_UPDATED;
            }
            targets.push(&c_settings);
        } else if opts.eager_mcp {
            if upsert_claude_eager_mcp_settings(&c_settings, opts.mcp_unified, r.dry)?
                == STATUS_UPDATED
            {
                st = STATUS_UPDATED;
            }
            targets.push(&c_settings);
        }
        r.record("claude", det, st, &targets);
    } else {
        r.record("claude", false, STATUS_SKIPPED, &[&c_json]);
    }

    // 2. Claude Desktop
    let cd_path = claude_desktop_config_path(env);
    let det = cd_path.parent().is_some_and(Path::is_dir) || cd_path.is_file();
    r.json_agent("claude-desktop", det, &cd_path, "mcpServers", &stdio_std)?;

    // 3. Antigravity (`--no-mcp` / `HYP_NO_MCP=1` skips `mcp_config.json` per `#180`)
    let agy_dir = env.dir_var(
        "ANTIGRAVITY_CLI_CONFIG_DIR",
        home.join(".gemini").join("config"),
    );
    let agy_mcp = agy_dir.join("mcp_config.json");
    let det = env.has_bin("agy")
        || home.join(".gemini").join("antigravity-cli").is_dir()
        || agy_dir.is_dir();
    if claude_no_mcp {
        if r.should_run("agy", det) {
            let st =
                if remove_json_mcp_keys(&agy_mcp, "mcpServers", false, r.dry)? == STATUS_REVERTED {
                    STATUS_UPDATED
                } else {
                    STATUS_ALREADY
                };
            r.record("agy", det, st, &[&agy_mcp]);
        } else {
            r.record("agy", false, STATUS_SKIPPED, &[&agy_mcp]);
        }
    } else {
        let agy_entry = with_env_if_unified(
            vec![
                ("command", js(mcp)),
                ("args", args_stdio()),
                ("disabled", J::Bool(false)),
            ],
            "env",
            opts.mcp_unified,
            allow_exec,
        );
        r.json_agent("agy", det, &agy_mcp, "mcpServers", &agy_entry)?;
    }

    // 4. Gemini CLI
    let gem_cfg = home.join(".gemini").join("settings.json");
    let det = env.has_bin("gemini") || gem_cfg.is_file();
    r.json_agent("gemini", det, &gem_cfg, "mcpServers", &stdio_std)?;

    // 5. Grok Build CLI (CLI-first by default per #152; opt-in MCP via HYP_GROK_MCP=1)
    let grok_dir = env.dir_var("GROK_HOME", home.join(".grok"));
    let grok_toml = grok_dir.join("config.toml");
    let grok_md = grok_dir.join("AGENTS.md");
    let det = env.has_bin("grok") || grok_dir.is_dir();
    let grok_use_mcp = env.grok_mcp_enabled();
    let mut grok_rules_wrote = false;
    if grok_use_mcp {
        r.toml_agent(
            "grok",
            det,
            &grok_toml,
            &[
                format!("command = {}", py_json_str(mcp)),
                "args = [\"--stdio\"]".to_owned(),
                "transport = \"stdio\"".to_owned(),
            ],
        )?;
    } else if r.should_run("grok", det) {
        let claude_active = r
            .results
            .iter()
            .any(|a| a.agent == "claude" && a.status != STATUS_SKIPPED);
        let shared_with_claude = claude_active
            && opts.rules
            && matches!(
                (
                    fs::canonicalize(&grok_md).ok(),
                    fs::canonicalize(c_dir.join("CLAUDE.md")).ok()
                ),
                (Some(g), Some(c)) if g == c
            );
        let grok_card = if shared_with_claude {
            CLAUDE_RULES_BLOCK
        } else {
            GROK_RULES_BLOCK
        };
        let mut st = upsert_rules_file_with(&grok_md, grok_card, r.dry)?;
        grok_rules_wrote = st == STATUS_UPDATED;
        let mut targets = vec![grok_md.as_path()];
        if remove_toml_mcp(&grok_toml, r.dry)? == STATUS_REVERTED {
            st = STATUS_UPDATED;
            targets.push(&grok_toml);
        }
        r.record("grok", det, st, &targets);
    } else {
        r.record("grok", false, STATUS_SKIPPED, &[&grok_md]);
    }

    // 6. Hermes
    let hermes_dir = env.dir_var("HERMES_HOME", home.join(".hermes"));
    let hermes_yaml = hermes_dir.join("config.yaml");
    let det = env.has_bin("hermes") || hermes_dir.is_dir();
    if r.should_run("hermes", det) {
        let st =
            upsert_yaml_mcp_hermes_mode(&hermes_yaml, mcp, opts.mcp_unified, allow_exec, r.dry)?;
        r.record("hermes", det, st, &[&hermes_yaml]);
    } else {
        r.record("hermes", false, STATUS_SKIPPED, &[&hermes_yaml]);
    }

    // 7. OpenClaw (config registration only)
    let oclaw_dir = home.join(".openclaw");
    let oclaw_xdg = xdg.join("openclaw");
    let det = env.has_bin("openclaw") || oclaw_dir.is_dir() || oclaw_xdg.is_dir();
    let oclaw_cfg = if oclaw_xdg.is_dir() {
        oclaw_xdg.join("mcp.json")
    } else {
        oclaw_dir.join("mcp.json")
    };
    if r.should_run("openclaw", det) {
        let mut st = upsert_json_mcp_key(
            &oclaw_cfg,
            "mcpServers",
            srv_key,
            Some(stale_key),
            &stdio_std,
            r.dry,
        )?;
        let legacy = oclaw_dir.join("openclaw.json");
        let mut targets = vec![oclaw_cfg.as_path()];
        if legacy.is_file() {
            if upsert_json_mcp_key(
                &legacy,
                "mcpServers",
                srv_key,
                Some(stale_key),
                &stdio_std,
                r.dry,
            )? == STATUS_UPDATED
            {
                st = STATUS_UPDATED;
            }
            targets.push(&legacy);
        }
        r.record("openclaw", det, st, &targets);
    } else {
        r.record("openclaw", false, STATUS_SKIPPED, &[&oclaw_cfg]);
    }

    // 8. Oh-My-Pi (`omp` / `oh-my-pi`)
    let omp_base = home
        .join(env.var("PI_CONFIG_DIR").unwrap_or(".omp"))
        .join("agent");
    let det = env.has_bin("omp")
        || env.has_bin("oh-my-pi")
        || omp_base.is_dir()
        || home.join(".omp").is_dir();
    let run = r.should_run("omp", det) || r.should_run("oh-my-pi", det);
    r.pi_agent(
        "oh-my-pi (omp)",
        run,
        det,
        &omp_base.join("mcp.json"),
        &omp_base.join("extensions").join("hyperdrive-omp.ts"),
    )?;

    // 9. Pi Coding Agent
    let pi_base = env.dir_var("PI_CODING_AGENT_DIR", home.join(".pi").join("agent"));
    let det = env.has_bin("pi") || pi_base.is_dir() || home.join(".pi").is_dir();
    let run = r.should_run("pi", det);
    r.pi_agent(
        "pi",
        run,
        det,
        &pi_base.join("mcp.json"),
        &pi_base.join("extensions").join("hyperdrive-pi.ts"),
    )?;

    // 10. OpenCode (https://opencode.ai/config.json McpLocalConfig schema)
    let oc_dir = xdg.join("opencode");
    let oc_cfg = if oc_dir.join("opencode.jsonc").is_file() {
        oc_dir.join("opencode.jsonc")
    } else {
        oc_dir.join("opencode.json")
    };
    let det = env.has_bin("opencode") || oc_dir.is_dir();
    if r.should_run("opencode", det) {
        let oc_entry = with_env_if_unified(
            vec![
                ("type", js("local")),
                ("command", J::Arr(vec![js(mcp), js("--stdio")])),
                ("enabled", J::Bool(true)),
            ],
            "environment",
            opts.mcp_unified,
            allow_exec,
        );
        let mut data = load_json_or_jsonc(&oc_cfg)?;
        if obj_get(&data, "$schema").is_none() {
            data.push(("$schema".into(), js("https://opencode.ai/config.json")));
        }
        let mut mcp_map = match obj_get(&data, "mcp") {
            Some(J::Obj(pairs)) => pairs.clone(),
            _ => Vec::new(),
        };
        let mut changed = false;
        if obj_get(&mcp_map, stale_key).is_some_and(is_hyperdrive_mcp_entry) {
            mcp_map.retain(|(k, _)| k != stale_key);
            changed = true;
        }
        if obj_get(&mcp_map, srv_key) != Some(&oc_entry) {
            obj_set(&mut mcp_map, srv_key, oc_entry);
            changed = true;
        }
        let st = if !changed {
            STATUS_ALREADY
        } else {
            obj_set(&mut data, "mcp", J::Obj(mcp_map));
            if !r.dry {
                atomic_write_text(&oc_cfg, &(py_dumps(&J::Obj(data)) + "\n"), 0o600)?;
            }
            STATUS_UPDATED
        };
        r.record("opencode", det, st, &[&oc_cfg]);
    } else {
        r.record("opencode", false, STATUS_SKIPPED, &[&oc_cfg]);
    }

    // 11. OpenAI Codex CLI
    let codex_dir = env.dir_var("CODEX_HOME", home.join(".codex"));
    let det = env.has_bin("codex") || codex_dir.is_dir();
    r.toml_agent(
        "codex",
        det,
        &codex_dir.join("config.toml"),
        &[
            format!("command = {}", py_json_str(mcp)),
            "args = [\"--stdio\"]".to_owned(),
        ],
    )?;

    // 12. Cursor
    let cur_dir = env.dir_var("CURSOR_CONFIG_DIR", home.join(".cursor"));
    let det = env.has_bin("cursor") || cur_dir.is_dir();
    r.json_agent(
        "cursor",
        det,
        &cur_dir.join("mcp.json"),
        "mcpServers",
        &stdio_std,
    )?;

    // 13. Windsurf
    let ws_dir = home.join(".codeium").join("windsurf");
    let det = env.has_bin("windsurf") || ws_dir.is_dir();
    r.json_agent(
        "windsurf",
        det,
        &ws_dir.join("mcp_config.json"),
        "mcpServers",
        &stdio_std,
    )?;

    // 14. Zed (`context_servers`)
    let zed_dir = xdg.join("zed");
    let det = env.has_bin("zed") || zed_dir.is_dir();
    let zed_entry = jobj(vec![(
        "command",
        with_env_if_unified(
            vec![("path", js(mcp)), ("args", args_stdio())],
            "env",
            opts.mcp_unified,
            allow_exec,
        ),
    )]);
    r.json_agent(
        "zed",
        det,
        &zed_dir.join("settings.json"),
        "context_servers",
        &zed_entry,
    )?;

    // 15. GitHub Copilot CLI
    let cop_dir = env.dir_var("COPILOT_HOME", home.join(".copilot"));
    let det = env.has_bin("copilot") || cop_dir.is_dir();
    let cop_entry = with_env_if_unified(
        vec![
            ("type", js("local")),
            ("command", js(mcp)),
            ("args", args_stdio()),
            ("tools", J::Arr(vec![js("*")])),
        ],
        "env",
        opts.mcp_unified,
        allow_exec,
    );
    r.json_agent(
        "copilot",
        det,
        &cop_dir.join("mcp-config.json"),
        "mcpServers",
        &cop_entry,
    )?;

    // 16-18. VS Code globalStorage agents: Cline, Roo Code, Kilo Code
    let gs_roots = vscode_global_storage_roots(env);
    let kilo_standalone = xdg.join("kilo").join("mcp.json");
    let gs_agents: [(&str, &str, &str, Option<&Path>); 3] = [
        (
            "cline",
            "saoudrizwan.claude-dev",
            "cline_mcp_settings.json",
            None,
        ),
        (
            "roo-code",
            "rooveterinaryinc.roo-cline",
            "mcp_settings.json",
            None,
        ),
        (
            "kilo",
            "kilocode.kilo-code",
            "mcp_settings.json",
            Some(&kilo_standalone),
        ),
    ];
    for (slug, ext_id, fname, standalone) in gs_agents {
        let mut targets: Vec<PathBuf> = gs_roots
            .iter()
            .map(|gr| gr.join(ext_id))
            .filter(|d| d.is_dir())
            .map(|d| d.join("settings").join(fname))
            .collect();
        if let Some(sa) = standalone
            && (sa.parent().is_some_and(Path::is_dir) || env.has_bin(slug))
        {
            targets.push(sa.to_path_buf());
        }
        let det = !targets.is_empty() || env.has_bin(slug);
        if r.should_run(slug, det) {
            if targets.is_empty() {
                targets.push(match standalone {
                    Some(sa) => sa.to_path_buf(),
                    None => home.join(format!(".{slug}")).join(fname),
                });
            }
            let mut st = STATUS_ALREADY;
            for t in &targets {
                if upsert_json_mcp_key(
                    t,
                    "mcpServers",
                    srv_key,
                    Some(stale_key),
                    &stdio_std,
                    r.dry,
                )? == STATUS_UPDATED
                {
                    st = STATUS_UPDATED;
                }
            }
            let refs: Vec<&Path> = targets.iter().map(PathBuf::as_path).collect();
            r.record(slug, det, st, &refs);
        } else {
            r.record(slug, false, STATUS_SKIPPED, &[]);
        }
    }

    // 19. Continue
    let cont_dir = home.join(".continue");
    let det = cont_dir.is_dir();
    r.json_agent(
        "continue",
        det,
        &cont_dir.join("mcpServers").join("hyperdrive.json"),
        "mcpServers",
        &stdio_std,
    )?;

    // 20. Goose
    let goose_dir = xdg.join("goose");
    let goose_yaml = goose_dir.join("config.yaml");
    let det = env.has_bin("goose") || goose_dir.is_dir();
    if r.should_run("goose", det) {
        let st = upsert_yaml_goose_mode(&goose_yaml, mcp, opts.mcp_unified, allow_exec, r.dry)?;
        r.record("goose", det, st, &[&goose_yaml]);
    } else {
        r.record("goose", false, STATUS_SKIPPED, &[&goose_yaml]);
    }

    // 21-27. Standard JSON MCP agents: Amp, Kiro, Qwen, Droid, Devin, Qoder, Kimi
    let qwen_dir = env.dir_var("QWEN_HOME", home.join(".qwen"));
    let qoder_dir = env.dir_var("QODER_CONFIG_DIR", home.join(".qoder"));
    let kimi_dir = env.dir_var("KIMI_CODE_HOME", home.join(".kimi-code"));
    let std_agents: [(&str, &str, PathBuf, PathBuf, &str); 7] = [
        (
            "amp",
            "amp",
            xdg.join("amp"),
            xdg.join("amp").join("settings.json"),
            "amp.mcpServers",
        ),
        (
            "kiro",
            "kiro",
            home.join(".kiro"),
            home.join(".kiro").join("settings").join("mcp.json"),
            "mcpServers",
        ),
        (
            "qwen",
            "qwen",
            qwen_dir.clone(),
            qwen_dir.join("settings.json"),
            "mcpServers",
        ),
        (
            "droid",
            "droid",
            home.join(".factory"),
            home.join(".factory").join("mcp.json"),
            "mcpServers",
        ),
        (
            "devin",
            "devin",
            xdg.join("devin"),
            xdg.join("devin").join("mcp.json"),
            "mcpServers",
        ),
        (
            "qoder",
            "qodercli",
            qoder_dir.clone(),
            qoder_dir.join("mcp.json"),
            "mcpServers",
        ),
        (
            "kimi",
            "kimi",
            kimi_dir.clone(),
            kimi_dir.join("mcp.json"),
            "mcpServers",
        ),
    ];
    for (slug, bin_name, cfg_dir, cfg_file, root_key) in &std_agents {
        let det = env.has_bin(bin_name) || cfg_dir.is_dir();
        r.json_agent(slug, det, cfg_file, root_key, &stdio_std)?;
    }

    let mut rules = Vec::new();
    if opts.rules {
        let files: [(&str, &[&str], PathBuf, &str); 5] = [
            (
                "claude",
                &["claude"],
                c_dir.join("CLAUDE.md"),
                CLAUDE_RULES_BLOCK,
            ),
            (
                "codex",
                &["codex"],
                codex_dir.join("AGENTS.md"),
                HYP_RULES_BLOCK,
            ),
            (
                "gemini",
                &["gemini", "agy"],
                home.join(".gemini").join("GEMINI.md"),
                if r.results
                    .iter()
                    .any(|a| a.agent == "agy" && a.status != STATUS_SKIPPED)
                {
                    if opts.no_mcp
                        || std::env::var("HYP_NO_MCP")
                            .ok()
                            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
                    {
                        AGY_NO_MCP_RULES_BLOCK
                    } else {
                        AGY_RULES_BLOCK
                    }
                } else {
                    HYP_RULES_BLOCK
                },
            ),
            (
                "grok",
                &["grok"],
                grok_dir.join("AGENTS.md"),
                GROK_RULES_BLOCK,
            ),
            (
                "opencode",
                &["opencode"],
                oc_dir.join("AGENTS.md"),
                HYP_RULES_BLOCK,
            ),
        ];
        let mut seen = HashSet::new();
        for (name, slugs, path, block) in files {
            let Some(agent) = r
                .results
                .iter()
                .find(|a| slugs.contains(&a.agent.as_str()) && a.status != STATUS_SKIPPED)
            else {
                continue;
            };
            let detected = agent.detected;
            let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if !seen.insert(key) {
                if name == "grok" {
                    let hyp_p = (!env.hyp_bin.is_empty()).then(|| Path::new(env.hyp_bin.as_str()));
                    let hst = upsert_grok_pretooluse_hook(&grok_toml, hyp_p, opts.dry_run)?;
                    rules.push(AgentResult {
                        agent: name.to_owned(),
                        detected,
                        status: hst,
                        targets: vec![pstr(&grok_toml)],
                    });
                }
                continue;
            }
            let mut st = if name == "grok" && !grok_use_mcp {
                if grok_rules_wrote {
                    STATUS_UPDATED
                } else {
                    STATUS_ALREADY
                }
            } else {
                upsert_rules_file_with(&path, block, opts.dry_run)?
            };
            let mut targets = vec![pstr(&path)];
            if name == "claude" {
                let c_settings = c_dir.join("settings.json");
                if prune_legacy_claude_rules_hook(&c_settings, opts.dry_run)? == STATUS_UPDATED {
                    st = STATUS_UPDATED;
                }
                let hyp_p = (!env.hyp_bin.is_empty()).then(|| Path::new(env.hyp_bin.as_str()));
                if upsert_claude_pretooluse_hook(&c_settings, hyp_p, opts.dry_run)?
                    == STATUS_UPDATED
                {
                    st = STATUS_UPDATED;
                }
                targets.push(pstr(&c_settings));
            } else if name == "grok" {
                let hyp_p = (!env.hyp_bin.is_empty()).then(|| Path::new(env.hyp_bin.as_str()));
                if upsert_grok_pretooluse_hook(&grok_toml, hyp_p, opts.dry_run)? == STATUS_UPDATED {
                    st = STATUS_UPDATED;
                }
                targets.push(pstr(&grok_toml));
            } else if name == "gemini"
                && r.results
                    .iter()
                    .any(|a| a.agent == "agy" && a.status != STATUS_SKIPPED)
            {
                let agy_hooks = agy_dir.join("hooks.json");
                let hyp_p = (!env.hyp_bin.is_empty()).then(|| Path::new(env.hyp_bin.as_str()));
                if upsert_agy_hooks_json(&agy_hooks, hyp_p, opts.dry_run)? == STATUS_UPDATED {
                    st = STATUS_UPDATED;
                }
                targets.push(pstr(&agy_hooks));
            }
            rules.push(AgentResult {
                agent: name.to_owned(),
                detected,
                status: st,
                targets,
            });
        }
    } else if opts.claude_hook {
        let hyp_p = (!env.hyp_bin.is_empty()).then(|| Path::new(env.hyp_bin.as_str()));
        if let Some(c_ag) = r
            .results
            .iter()
            .find(|a| a.agent == "claude" && a.status != STATUS_SKIPPED)
        {
            let c_settings = c_dir.join("settings.json");
            let st = upsert_claude_pretooluse_hook(&c_settings, hyp_p, opts.dry_run)?;
            rules.push(AgentResult {
                agent: "claude".to_owned(),
                detected: c_ag.detected,
                status: st,
                targets: vec![pstr(&c_settings)],
            });
        }
        if let Some(g_ag) = r
            .results
            .iter()
            .find(|a| a.agent == "grok" && a.status != STATUS_SKIPPED)
        {
            let st = upsert_grok_pretooluse_hook(&grok_toml, hyp_p, opts.dry_run)?;
            rules.push(AgentResult {
                agent: "grok".to_owned(),
                detected: g_ag.detected,
                status: st,
                targets: vec![pstr(&grok_toml)],
            });
        }
        if let Some(a_ag) = r
            .results
            .iter()
            .find(|a| a.agent == "agy" && a.status != STATUS_SKIPPED)
        {
            let agy_hooks = agy_dir.join("hooks.json");
            let st = upsert_agy_hooks_json(&agy_hooks, hyp_p, opts.dry_run)?;
            rules.push(AgentResult {
                agent: "agy".to_owned(),
                detected: a_ag.detected,
                status: st,
                targets: vec![pstr(&agy_hooks)],
            });
        }
    }

    Ok(SetupSummary {
        hyp_bin: env.hyp_bin.clone(),
        mcp_bin: env.mcp_bin.clone(),
        dry_run: opts.dry_run,
        mcp_unified: opts.mcp_unified,
        slim_tools: opts.slim_tools,
        eager_mcp: opts.eager_mcp,
        results: r.results,
        rules,
    })
}

// ---------------------------------------------------------------------------------------------
// hd <-> hyp sibling link and content index
// ---------------------------------------------------------------------------------------------

#[cfg(unix)]
fn dir_writable(dir: &Path) -> bool {
    access_ok(dir, libc::W_OK)
}

#[cfg(not(unix))]
fn dir_writable(dir: &Path) -> bool {
    fs::metadata(dir).is_ok_and(|m| !m.permissions().readonly())
}

/// Ensures the `hd` <-> `hyp` sibling of `exe` exists (unix: relative symlink; Windows: hard
/// link, else copy). Returns `created`, `exists`, `would_create` (dry run), `skipped_...` or
/// `failed: ...`.
#[cfg(test)]
pub fn ensure_sibling_link(exe: &Path, dry_run: bool) -> String {
    let Some(name) = exe.file_name().and_then(|n| n.to_str()) else {
        return "skipped_no_file_name".into();
    };
    let file = Path::new(name);
    let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let sibling_stem = if stem.eq_ignore_ascii_case("hd") {
        "hyp"
    } else if stem.eq_ignore_ascii_case("hyp") {
        "hd"
    } else {
        return "skipped_not_hd_or_hyp".into();
    };
    let sibling_name = match file.extension().and_then(|e| e.to_str()) {
        Some(ext) => format!("{sibling_stem}.{ext}"),
        None => sibling_stem.to_owned(),
    };
    let Some(dir) = exe.parent().filter(|d| !d.as_os_str().is_empty()) else {
        return "skipped_no_parent_dir".into();
    };
    let sibling = dir.join(&sibling_name);
    if fs::symlink_metadata(&sibling).is_ok() {
        return "exists".into();
    }
    // Adding files inside a signed app bundle would break its code signature.
    if exe
        .components()
        .any(|c| c.as_os_str().to_string_lossy().ends_with(".app"))
    {
        return "skipped_app_bundle".into();
    }
    if !dir_writable(dir) {
        return "skipped_dir_not_writable".into();
    }
    if dry_run {
        return "would_create".into();
    }
    match create_sibling(exe, name, &sibling) {
        Ok(()) => "created".into(),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => "exists".into(),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => "skipped_dir_not_writable".into(),
        Err(e) => format!("failed: {e}"),
    }
}

#[cfg(all(test, unix))]
fn create_sibling(_exe: &Path, name: &str, sibling: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(name, sibling)
}

#[cfg(all(test, not(unix)))]
fn create_sibling(exe: &Path, _name: &str, sibling: &Path) -> io::Result<()> {
    match fs::hard_link(exe, sibling) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
        Err(_) => fs::copy(exe, sibling).map(|_| ()),
    }
}

#[cfg(unix)]
fn create_link_target(exe: &Path, same_dir_name: Option<&str>, dst: &Path) -> io::Result<()> {
    match same_dir_name {
        Some(rel) => std::os::unix::fs::symlink(rel, dst),
        None => std::os::unix::fs::symlink(exe, dst),
    }
}

#[cfg(not(unix))]
fn create_link_target(exe: &Path, _same_dir_name: Option<&str>, dst: &Path) -> io::Result<()> {
    match fs::hard_link(exe, dst) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
        Err(_) => fs::copy(exe, dst).map(|_| ()),
    }
}

#[cfg(unix)]
fn is_hyperdrive_cli_link(path: &Path, _exe: Option<&Path>) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_symlink() {
        return false;
    }
    fs::read_link(path)
        .ok()
        .and_then(|target| {
            target
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("hyp") || s.eq_ignore_ascii_case("hd"))
        })
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_hyperdrive_cli_link(path: &Path, exe: Option<&Path>) -> bool {
    let Ok(cand_meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if cand_meta.is_dir() {
        return false;
    }
    let Some(exe) = exe else {
        return false;
    };
    let Ok(exe_meta) = fs::metadata(exe) else {
        return false;
    };
    if cand_meta.len() == 0 || cand_meta.len() != exe_meta.len() {
        return false;
    }
    match (fs::read(path), fs::read(exe)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn is_shared_cargo_target_outside_home(target_dir: &Path, senv: &SetupEnv) -> bool {
    !target_dir.starts_with(&senv.home)
        && target_dir.join("deps").is_dir()
        && senv.home.starts_with(env::temp_dir())
}

/// Ensures `hd` (or `hyp`), `hgrep`, and `hfind` links pointing to `exe` exist in `exe`'s bin
/// directory when writable (or `~/.local/bin` when `exe` is inside a `.app` bundle), never
/// overwriting an existing non-Hyperdrive regular file.
pub fn ensure_cli_links(
    senv: &SetupEnv,
    exe: Option<&Path>,
    dry_run: bool,
) -> (String, Vec<(String, String)>) {
    let Some(exe) = exe else {
        return ("skipped_no_current_exe".into(), Vec::new());
    };
    let Some(name) = exe.file_name().and_then(|n| n.to_str()) else {
        return ("skipped_no_file_name".into(), Vec::new());
    };
    let file = Path::new(name);
    let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let sibling_stem = if stem.eq_ignore_ascii_case("hd") {
        "hyp"
    } else if stem.eq_ignore_ascii_case("hyp") {
        "hd"
    } else {
        return ("skipped_not_hd_or_hyp".into(), Vec::new());
    };
    let ext = file.extension().and_then(|e| e.to_str());
    let in_app_bundle = exe
        .components()
        .any(|c| c.as_os_str().to_string_lossy().ends_with(".app"));
    let (target_dir, same_dir) = if in_app_bundle {
        (senv.home.join(".local").join("bin"), false)
    } else {
        let Some(dir) = exe.parent().filter(|d| !d.as_os_str().is_empty()) else {
            return ("skipped_no_parent_dir".into(), Vec::new());
        };
        (dir.to_path_buf(), true)
    };

    if is_shared_cargo_target_outside_home(&target_dir, senv) {
        return ("skipped_cargo_target_dir".into(), Vec::new());
    }

    if !target_dir.exists() {
        if !dry_run && fs::create_dir_all(&target_dir).is_err() {
            return ("skipped_dir_not_writable".into(), Vec::new());
        }
    } else if !dir_writable(&target_dir) {
        return ("skipped_dir_not_writable".into(), Vec::new());
    }

    let mut sibling_status = String::from("exists");
    let mut statuses: Vec<(String, String)> = Vec::new();

    for link_stem in [sibling_stem, "hgrep", "hfind"] {
        let fname = match ext {
            Some(e) => format!("{link_stem}.{e}"),
            None => link_stem.to_owned(),
        };
        let dst = target_dir.join(&fname);
        let st = if fs::symlink_metadata(&dst).is_ok() {
            if is_hyperdrive_cli_link(&dst, Some(exe)) || link_stem == sibling_stem {
                "exists".to_owned()
            } else {
                "skipped_existing_file".to_owned()
            }
        } else if dry_run {
            "would_create".to_owned()
        } else {
            let rel_name = same_dir.then_some(name);
            match create_link_target(exe, rel_name, &dst) {
                Ok(()) => "created".to_owned(),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => "exists".to_owned(),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    "skipped_dir_not_writable".to_owned()
                }
                Err(e) => format!("failed: {e}"),
            }
        };
        if link_stem == sibling_stem {
            if in_app_bundle && st == "exists" && same_dir {
                sibling_status = "skipped_app_bundle".into();
            } else {
                sibling_status = st.clone();
            }
        }
        statuses.push((fname, st));
    }

    (sibling_status, statuses)
}

/// Removes `hd` (or `hyp`) sibling, `hgrep`, and `hfind` CLI links created by `hyp setup`, never
/// deleting the installed primary binary or non-Hyperdrive regular files (`#150`).
pub fn remove_cli_links(senv: &SetupEnv, exe: Option<&Path>, dry_run: bool) -> Vec<String> {
    let mut scan_dirs = vec![senv.home.join(".local").join("bin"), senv.home.join("bin")];
    if let Some(e) = exe
        && let Some(dir) = e.parent()
        && !e
            .components()
            .any(|c| c.as_os_str().to_string_lossy().ends_with(".app"))
        && !is_shared_cargo_target_outside_home(dir, senv)
        && !scan_dirs.iter().any(|d| d == dir)
    {
        scan_dirs.push(dir.to_path_buf());
    }

    let exe_stem = exe
        .and_then(|e| e.file_stem())
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    let sibling_stem = match exe_stem.as_deref() {
        Some("hd") => Some("hyp"),
        Some("hyp") => Some("hd"),
        _ => None,
    };
    let mut stems: Vec<&str> = Vec::with_capacity(3);
    if let Some(sib) = sibling_stem {
        stems.push(sib);
    }
    stems.push("hgrep");
    stems.push("hfind");

    #[cfg(not(unix))]
    let exe_canon = exe.and_then(|e| fs::canonicalize(e).ok());

    let mut removed = Vec::new();
    for dir in scan_dirs {
        for &stem in &stems {
            let cand = dir.join(exe_name(stem));
            if let Some(e) = exe
                && cand == e
            {
                continue;
            }
            if !is_hyperdrive_cli_link(&cand, exe) {
                continue;
            }
            #[cfg(not(unix))]
            if let Some(ref ec) = exe_canon
                && fs::canonicalize(&cand).ok().as_ref() == Some(ec)
            {
                continue;
            }
            let cand_str = pstr(&cand);
            if dry_run || fs::remove_file(&cand).is_ok() {
                removed.push(cand_str);
            }
        }
    }
    removed
}

// ---------------------------------------------------------------------------------------------
// Atomic revert across all 27 AI coding agents
// ---------------------------------------------------------------------------------------------

fn remove_json_mcp_keys(
    path: &Path,
    root_key: &str,
    delete_if_only_empty_root: bool,
    dry_run: bool,
) -> Result<&'static str, String> {
    if !path.is_file() {
        return Ok(STATUS_CLEAN);
    }
    let mut data = load_json_or_jsonc(path)?;
    let Some(J::Obj(mut servers)) = obj_get(&data, root_key).cloned() else {
        return Ok(STATUS_CLEAN);
    };
    let before_len = servers.len();
    servers.retain(|(k, v)| {
        if k == "hyperdrive" {
            false
        } else if k == "hd" {
            !is_hyperdrive_mcp_entry(v)
        } else {
            true
        }
    });
    if servers.len() == before_len {
        return Ok(STATUS_CLEAN);
    }
    if delete_if_only_empty_root && servers.is_empty() && data.len() == 1 {
        if !dry_run {
            fs::remove_file(path).map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
        }
        return Ok(STATUS_REVERTED);
    }
    obj_set(&mut data, root_key, J::Obj(servers));
    if !dry_run {
        atomic_write_text(path, &(py_dumps(&J::Obj(data)) + "\n"), 0o600)?;
    }
    Ok(STATUS_REVERTED)
}

fn tidy_blank_runs_and_eof(raw: &str) -> String {
    let mut collapsed = String::with_capacity(raw.len());
    let mut nl_run = 0usize;
    for ch in raw.chars() {
        if ch == '\n' {
            nl_run += 1;
            if nl_run <= 2 {
                collapsed.push('\n');
            }
        } else {
            nl_run = 0;
            collapsed.push(ch);
        }
    }
    let trimmed = collapsed.trim_matches('\n');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}\n")
    }
}

fn remove_toml_mcp(path: &Path, dry_run: bool) -> Result<&'static str, String> {
    if !path.is_file() {
        return Ok(STATUS_CLEAN);
    }
    let existing = read_text(path)?;
    let mut work = remove_toml_section(&existing, "[mcp_servers.hd.env]", false);
    work = remove_toml_section(&work, "[mcp_servers.hyperdrive.env]", false);
    work = remove_toml_section(&work, "[mcp_servers.hd]", true);
    work = remove_toml_section(&work, "[mcp_servers.hyperdrive]", false);
    if work == existing {
        return Ok(STATUS_CLEAN);
    }
    let cleaned = tidy_blank_runs_and_eof(&work);
    if !dry_run {
        atomic_write_text(path, &cleaned, 0o600)?;
    }
    Ok(STATUS_REVERTED)
}

fn strip_empty_yaml_top_section(raw: &str, top_key_line: &str) -> String {
    if find_line_pattern(raw, top_key_line).is_none() {
        return raw.to_owned();
    }
    let lines = py_splitlines_keepends(raw);
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < lines.len() {
        if lines[i].trim_end_matches(['\r', '\n', ' ', '\t']) == top_key_line {
            let mut j = i + 1;
            let mut has_children = false;
            while j < lines.len() {
                let l = lines[j];
                let t = l.trim();
                if t.is_empty() {
                    j += 1;
                    continue;
                }
                if l.starts_with(' ') || l.starts_with('\t') {
                    has_children = true;
                }
                break;
            }
            if !has_children {
                i = j;
                continue;
            }
        }
        out.push_str(lines[i]);
        i += 1;
    }
    out
}

fn remove_yaml_mcp(path: &Path, top_key_line: &str, dry_run: bool) -> Result<&'static str, String> {
    if !path.is_file() {
        return Ok(STATUS_CLEAN);
    }
    let existing = read_text(path)?;
    let mut work = remove_yaml_server_block(&existing, "  hd:", true);
    work = remove_yaml_server_block(&work, "  hyperdrive:", false);
    if work == existing {
        return Ok(STATUS_CLEAN);
    }
    work = strip_empty_yaml_top_section(&work, top_key_line);
    let cleaned = tidy_blank_runs_and_eof(&work);
    if !dry_run {
        atomic_write_text(path, &cleaned, 0o600)?;
    }
    Ok(STATUS_REVERTED)
}

fn remove_rules_text(raw: &str) -> Option<String> {
    let s = raw.find(HYP_RULES_START)?;
    let e_rel = raw[s..].find(HYP_RULES_END)?;
    let mut end = s + e_rel + HYP_RULES_END.len();
    if raw[end..].starts_with("\r\n") {
        end += 2;
    } else if raw[end..].starts_with('\n') {
        end += 1;
    }
    let before = &raw[..s];
    let after = &raw[end..];
    let out = if after.trim().is_empty() {
        let b = before.trim_end_matches(['\n', '\r', ' ', '\t']);
        if b.is_empty() {
            String::new()
        } else {
            format!("{b}\n")
        }
    } else if before.trim().is_empty() {
        after.trim_start_matches(['\n', '\r']).to_owned()
    } else {
        let b = before.trim_end_matches(['\n', '\r']);
        let a = after.trim_start_matches(['\n', '\r']);
        let sep = if before.ends_with("\n\n") || after.starts_with('\n') {
            "\n\n"
        } else {
            "\n"
        };
        format!("{b}{sep}{a}")
    };
    (out != raw).then_some(out)
}

fn remove_rules_file(path: &Path, dry_run: bool) -> Result<&'static str, String> {
    if !path.is_file() {
        return Ok(STATUS_CLEAN);
    }
    let raw = read_text(path)?;
    let Some(cleaned) = remove_rules_text(&raw) else {
        return Ok(STATUS_CLEAN);
    };
    if !dry_run {
        let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        atomic_write_text(&target, &cleaned, 0o644)?;
    }
    Ok(STATUS_REVERTED)
}

fn remove_claude_hyperdrive_settings(path: &Path, dry_run: bool) -> Result<&'static str, String> {
    if !path.is_file() {
        return Ok(STATUS_CLEAN);
    }
    let mut data = load_json_or_jsonc(path)?;
    let mut changed = false;

    // 1. Clean `hooks.UserPromptSubmit` (`CLAUDE_RULES_HOOK_MARKER`), `hooks.PreToolUse`, and
    //    `hooks.PostToolUse` (`CLAUDE_PRETOOLUSE_HOOK_MARKER`).
    if let Some(J::Obj(mut hooks_obj)) = obj_get(&data, "hooks").cloned() {
        let mut any_hook_changed = false;
        for (event_key, marker) in [
            ("UserPromptSubmit", CLAUDE_RULES_HOOK_MARKER),
            ("PreToolUse", CLAUDE_PRETOOLUSE_HOOK_MARKER),
            ("PostToolUse", CLAUDE_PRETOOLUSE_HOOK_MARKER),
        ] {
            if let Some(J::Arr(arr)) = obj_get(&hooks_obj, event_key).cloned() {
                let mut new_arr = Vec::with_capacity(arr.len());
                let mut ev_changed = false;
                for entry in arr {
                    if let J::Obj(mut ep) = entry {
                        if let Some(J::Arr(inners)) = obj_get(&ep, "hooks").cloned() {
                            let before_n = inners.len();
                            let kept: Vec<J> = inners
                                .into_iter()
                                .filter(|h| {
                                    let J::Obj(hp) = h else {
                                        return true;
                                    };
                                    !matches!(
                                        obj_get(hp, "command"),
                                        Some(J::Str(cmd)) if cmd.contains(marker)
                                    )
                                })
                                .collect();
                            if kept.len() != before_n {
                                ev_changed = true;
                            }
                            if !kept.is_empty() {
                                obj_set(&mut ep, "hooks", J::Arr(kept));
                                new_arr.push(J::Obj(ep));
                            }
                        } else {
                            new_arr.push(J::Obj(ep));
                        }
                    } else {
                        new_arr.push(entry);
                    }
                }
                if ev_changed {
                    any_hook_changed = true;
                    if new_arr.is_empty() {
                        hooks_obj.retain(|(k, _)| k != event_key);
                    } else {
                        obj_set(&mut hooks_obj, event_key, J::Arr(new_arr));
                    }
                }
            }
        }
        if any_hook_changed {
            changed = true;
            if hooks_obj.is_empty() {
                data.retain(|(k, _)| k != "hooks");
            } else {
                obj_set(&mut data, "hooks", J::Obj(hooks_obj));
            }
        }
    }

    // 2. Clean `permissions.allow` (`mcp__hd__hd`, `mcp__hyperdrive`) and `--slim-tools` deny entries.
    let mut had_hyp_perm = false;
    if let Some(J::Obj(mut perms)) = obj_get(&data, "permissions").cloned() {
        let mut perm_changed = false;
        if let Some(J::Arr(mut allow)) = obj_get(&perms, "allow").cloned() {
            let before_n = allow.len();
            allow.retain(
                |v| !matches!(v, J::Str(s) if s == "mcp__hd__hd" || s == "mcp__hyperdrive"),
            );
            if allow.len() != before_n {
                perm_changed = true;
                had_hyp_perm = true;
                if allow.is_empty() {
                    perms.retain(|(k, _)| k != "allow");
                } else {
                    obj_set(&mut perms, "allow", J::Arr(allow));
                }
            }
        }
        if let Some(J::Arr(deny)) = obj_get(&perms, "deny").cloned() {
            let grep_pos = deny
                .iter()
                .position(|v| matches!(v, J::Str(s) if s == "Grep"));
            let has_glob = deny.iter().any(|v| matches!(v, J::Str(s) if s == "Glob"));
            if let Some(gpos) = grep_pos
                && has_glob
            {
                let mut new_deny = Vec::with_capacity(deny.len());
                for (idx, item) in deny.into_iter().enumerate() {
                    let drop_item = idx >= gpos
                        && matches!(
                            &item,
                            J::Str(s) if CLAUDE_SLIM_DENY_UNIFIED_BLOAT.contains(&s.as_str())
                        );
                    if drop_item {
                        perm_changed = true;
                        had_hyp_perm = true;
                    } else {
                        new_deny.push(item);
                    }
                }
                if new_deny.is_empty() {
                    perms.retain(|(k, _)| k != "deny");
                } else {
                    obj_set(&mut perms, "deny", J::Arr(new_deny));
                }
            }
        }
        if perm_changed {
            changed = true;
            if perms.is_empty() {
                data.retain(|(k, _)| k != "permissions");
            } else {
                obj_set(&mut data, "permissions", J::Obj(perms));
            }
        }
    }

    // 3. Clean `env.ENABLE_TOOL_SEARCH` inserted by `--slim-tools` / `--eager-mcp`.
    if let Some(J::Obj(mut env_pairs)) = obj_get(&data, "env").cloned()
        && had_hyp_perm
        && obj_get(&env_pairs, "ENABLE_TOOL_SEARCH") == Some(&js("false"))
    {
        env_pairs.retain(|(k, _)| k != "ENABLE_TOOL_SEARCH");
        changed = true;
        if env_pairs.is_empty() {
            data.retain(|(k, _)| k != "env");
        } else {
            obj_set(&mut data, "env", J::Obj(env_pairs));
        }
    }

    if !changed {
        return Ok(STATUS_CLEAN);
    }
    if !dry_run {
        atomic_write_text(path, &(py_dumps(&J::Obj(data)) + "\n"), 0o600)?;
    }
    Ok(STATUS_REVERTED)
}

#[derive(Debug, Clone)]
pub struct RevertSummary {
    pub dry_run: bool,
    pub results: Vec<AgentResult>,
    pub rules: Vec<AgentResult>,
    pub removed_links: Vec<String>,
}

impl RevertSummary {
    pub fn reverted_count(&self) -> usize {
        self.results
            .iter()
            .filter(|r| r.status == STATUS_REVERTED)
            .count()
    }

    pub fn clean_count(&self) -> usize {
        self.results
            .iter()
            .filter(|r| r.status == STATUS_CLEAN)
            .count()
    }

    fn to_json(&self) -> J {
        let as_json = |list: &[AgentResult]| -> Vec<J> {
            list.iter()
                .map(|r| {
                    jobj(vec![
                        ("agent", js(&r.agent)),
                        ("detected", J::Bool(r.detected)),
                        ("status", js(r.status)),
                        ("targets", J::Arr(r.targets.iter().map(|t| js(t)).collect())),
                    ])
                })
                .collect()
        };
        let mut pairs = vec![
            ("dry_run", J::Bool(self.dry_run)),
            (
                "supported_agents_total",
                J::Num(self.results.len().to_string()),
            ),
            (
                "reverted_agents_count",
                J::Num(self.reverted_count().to_string()),
            ),
            (
                "already_clean_agents_count",
                J::Num(self.clean_count().to_string()),
            ),
            ("results", J::Arr(as_json(&self.results))),
        ];
        if !self.rules.is_empty() {
            pairs.push(("rules", J::Arr(as_json(&self.rules))));
        }
        if !self.removed_links.is_empty() {
            pairs.push((
                "removed_cli_links",
                J::Arr(self.removed_links.iter().map(|s| js(s)).collect()),
            ));
        }
        jobj(pairs)
    }
}

/// Atomically reverses every `hyp setup` touchpoint across all 27 agents.
pub fn revert_with_env(env: &SetupEnv, opts: &RevertOpts) -> Result<RevertSummary, String> {
    let home = env.home.as_path();
    let xdg = env.xdg_config.as_path();
    let selected: HashSet<String> = opts.agents.iter().map(|a| a.to_ascii_lowercase()).collect();
    let should_run = |slug: &str, detected: bool| -> bool {
        if !selected.is_empty() {
            selected.contains(slug)
        } else {
            opts.all || detected
        }
    };
    let mut results: Vec<AgentResult> = Vec::with_capacity(27);
    let mut rules: Vec<AgentResult> = Vec::new();
    let mut seen_rules: HashSet<PathBuf> = HashSet::new();

    let mut clean_rule_for =
        |rule_name: &str, detected: bool, path: &Path| -> Result<bool, String> {
            let key = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
            if !seen_rules.insert(key) {
                return Ok(false);
            }
            let st = remove_rules_file(path, opts.dry_run)?;
            if st == STATUS_REVERTED || path.is_file() {
                rules.push(AgentResult {
                    agent: rule_name.to_owned(),
                    detected,
                    status: st,
                    targets: vec![pstr(path)],
                });
            }
            Ok(st == STATUS_REVERTED)
        };

    // 1. Claude Code (.claude.json + .claude/settings.json + .claude/CLAUDE.md)
    let c_dir = env.dir_var("CLAUDE_CONFIG_DIR", home.join(".claude"));
    let c_json = home.join(".claude.json");
    let c_settings = c_dir.join("settings.json");
    let c_md = c_dir.join("CLAUDE.md");
    let det = env.has_bin("claude") || c_dir.is_dir() || c_json.is_file();
    if should_run("claude", det) {
        let mut rev =
            remove_json_mcp_keys(&c_json, "mcpServers", false, opts.dry_run)? == STATUS_REVERTED;
        let mut targets = vec![pstr(&c_json)];
        if remove_claude_hyperdrive_settings(&c_settings, opts.dry_run)? == STATUS_REVERTED {
            rev = true;
            targets.push(pstr(&c_settings));
        } else if c_settings.is_file() {
            targets.push(pstr(&c_settings));
        }
        if clean_rule_for("claude", det, &c_md)? {
            rev = true;
            targets.push(pstr(&c_md));
        }
        results.push(AgentResult {
            agent: "claude".into(),
            detected: det,
            status: if rev { STATUS_REVERTED } else { STATUS_CLEAN },
            targets,
        });
    } else {
        results.push(AgentResult {
            agent: "claude".into(),
            detected: false,
            status: STATUS_SKIPPED,
            targets: vec![pstr(&c_json)],
        });
    }

    // 2. Claude Desktop
    let cd_path = claude_desktop_config_path(env);
    let det = cd_path.parent().is_some_and(Path::is_dir) || cd_path.is_file();
    if should_run("claude-desktop", det) {
        let st = remove_json_mcp_keys(&cd_path, "mcpServers", false, opts.dry_run)?;
        results.push(AgentResult {
            agent: "claude-desktop".into(),
            detected: det,
            status: st,
            targets: vec![pstr(&cd_path)],
        });
    } else {
        results.push(AgentResult {
            agent: "claude-desktop".into(),
            detected: false,
            status: STATUS_SKIPPED,
            targets: vec![pstr(&cd_path)],
        });
    }

    // 3. Antigravity
    let agy_dir = env.dir_var(
        "ANTIGRAVITY_CLI_CONFIG_DIR",
        home.join(".gemini").join("config"),
    );
    let agy_mcp = agy_dir.join("mcp_config.json");
    let agy_hooks = agy_dir.join("hooks.json");
    let gem_md = home.join(".gemini").join("GEMINI.md");
    let det_agy = env.has_bin("agy")
        || home.join(".gemini").join("antigravity-cli").is_dir()
        || agy_dir.is_dir()
        || agy_mcp.is_file()
        || agy_hooks.is_file();
    if should_run("agy", det_agy) {
        let mut rev =
            remove_json_mcp_keys(&agy_mcp, "mcpServers", false, opts.dry_run)? == STATUS_REVERTED;
        let mut targets = vec![pstr(&agy_mcp)];
        if remove_agy_hooks_json(&agy_hooks, opts.dry_run)? == STATUS_REVERTED {
            rev = true;
            targets.push(pstr(&agy_hooks));
        }
        // If `gemini` is not also selected, let `agy` clean shared `~/.gemini/GEMINI.md`.
        if !selected.is_empty()
            && !selected.contains("gemini")
            && clean_rule_for("gemini", det_agy, &gem_md)?
        {
            rev = true;
            targets.push(pstr(&gem_md));
        }
        results.push(AgentResult {
            agent: "agy".into(),
            detected: det_agy,
            status: if rev { STATUS_REVERTED } else { STATUS_CLEAN },
            targets,
        });
    } else {
        results.push(AgentResult {
            agent: "agy".into(),
            detected: false,
            status: STATUS_SKIPPED,
            targets: vec![pstr(&agy_mcp)],
        });
    }

    // 4. Gemini CLI
    let gem_cfg = home.join(".gemini").join("settings.json");
    let det_gem = env.has_bin("gemini") || gem_cfg.is_file() || gem_md.is_file();
    if should_run("gemini", det_gem) {
        let mut rev =
            remove_json_mcp_keys(&gem_cfg, "mcpServers", false, opts.dry_run)? == STATUS_REVERTED;
        let mut targets = vec![pstr(&gem_cfg)];
        if clean_rule_for("gemini", det_gem, &gem_md)? {
            rev = true;
            targets.push(pstr(&gem_md));
        }
        results.push(AgentResult {
            agent: "gemini".into(),
            detected: det_gem,
            status: if rev { STATUS_REVERTED } else { STATUS_CLEAN },
            targets,
        });
    } else {
        if det_agy && should_run("agy", det_agy) {
            let _ = clean_rule_for("gemini", det_agy, &gem_md)?;
        }
        results.push(AgentResult {
            agent: "gemini".into(),
            detected: false,
            status: STATUS_SKIPPED,
            targets: vec![pstr(&gem_cfg)],
        });
    }

    // 5. Grok Build CLI
    let grok_dir = env.dir_var("GROK_HOME", home.join(".grok"));
    let grok_toml = grok_dir.join("config.toml");
    let grok_md = grok_dir.join("AGENTS.md");
    let det = env.has_bin("grok") || grok_dir.is_dir();
    if should_run("grok", det) {
        let mut rev = remove_toml_mcp(&grok_toml, opts.dry_run)? == STATUS_REVERTED;
        if remove_grok_pretooluse_hook(&grok_toml, opts.dry_run)? == STATUS_REVERTED {
            rev = true;
        }
        let mut targets = vec![pstr(&grok_toml)];
        if clean_rule_for("grok", det, &grok_md)? {
            rev = true;
            targets.push(pstr(&grok_md));
        }
        results.push(AgentResult {
            agent: "grok".into(),
            detected: det,
            status: if rev { STATUS_REVERTED } else { STATUS_CLEAN },
            targets,
        });
    } else {
        results.push(AgentResult {
            agent: "grok".into(),
            detected: false,
            status: STATUS_SKIPPED,
            targets: vec![pstr(&grok_toml)],
        });
    }

    // 6. Hermes
    let hermes_dir = env.dir_var("HERMES_HOME", home.join(".hermes"));
    let hermes_yaml = hermes_dir.join("config.yaml");
    let det = env.has_bin("hermes") || hermes_dir.is_dir();
    if should_run("hermes", det) {
        let st = remove_yaml_mcp(&hermes_yaml, "mcp_servers:", opts.dry_run)?;
        results.push(AgentResult {
            agent: "hermes".into(),
            detected: det,
            status: st,
            targets: vec![pstr(&hermes_yaml)],
        });
    } else {
        results.push(AgentResult {
            agent: "hermes".into(),
            detected: false,
            status: STATUS_SKIPPED,
            targets: vec![pstr(&hermes_yaml)],
        });
    }

    // 7. OpenClaw
    let oclaw_dir = home.join(".openclaw");
    let oclaw_xdg = xdg.join("openclaw");
    let det = env.has_bin("openclaw") || oclaw_dir.is_dir() || oclaw_xdg.is_dir();
    let oclaw_cfg = if oclaw_xdg.is_dir() {
        oclaw_xdg.join("mcp.json")
    } else {
        oclaw_dir.join("mcp.json")
    };
    if should_run("openclaw", det) {
        let mut rev = false;
        let mut targets = Vec::new();
        for p in [
            oclaw_xdg.join("mcp.json"),
            oclaw_dir.join("mcp.json"),
            oclaw_dir.join("openclaw.json"),
        ] {
            if p.is_file() {
                if remove_json_mcp_keys(&p, "mcpServers", false, opts.dry_run)? == STATUS_REVERTED {
                    rev = true;
                }
                let ps = pstr(&p);
                if !targets.contains(&ps) {
                    targets.push(ps);
                }
            }
        }
        if targets.is_empty() {
            targets.push(pstr(&oclaw_cfg));
        }
        results.push(AgentResult {
            agent: "openclaw".into(),
            detected: det,
            status: if rev { STATUS_REVERTED } else { STATUS_CLEAN },
            targets,
        });
    } else {
        results.push(AgentResult {
            agent: "openclaw".into(),
            detected: false,
            status: STATUS_SKIPPED,
            targets: vec![pstr(&oclaw_cfg)],
        });
    }

    // 8 & 9. Oh-My-Pi (`omp`) and Pi (`pi`)
    let omp_base = home
        .join(env.var("PI_CONFIG_DIR").unwrap_or(".omp"))
        .join("agent");
    let det_omp = env.has_bin("omp")
        || env.has_bin("oh-my-pi")
        || omp_base.is_dir()
        || home.join(".omp").is_dir();
    let run_omp = should_run("omp", det_omp) || should_run("oh-my-pi", det_omp);
    let pi_base = env.dir_var("PI_CODING_AGENT_DIR", home.join(".pi").join("agent"));
    let det_pi = env.has_bin("pi") || pi_base.is_dir() || home.join(".pi").is_dir();
    let run_pi = should_run("pi", det_pi);

    for (disp_name, do_run, det_flag, mcp_p, ext_p) in [
        (
            "oh-my-pi (omp)",
            run_omp,
            det_omp,
            omp_base.join("mcp.json"),
            omp_base.join("extensions").join("hyperdrive-omp.ts"),
        ),
        (
            "pi",
            run_pi,
            det_pi,
            pi_base.join("mcp.json"),
            pi_base.join("extensions").join("hyperdrive-pi.ts"),
        ),
    ] {
        if !do_run {
            results.push(AgentResult {
                agent: disp_name.into(),
                detected: false,
                status: STATUS_SKIPPED,
                targets: vec![pstr(&mcp_p)],
            });
            continue;
        }
        let mut rev =
            remove_json_mcp_keys(&mcp_p, "mcpServers", false, opts.dry_run)? == STATUS_REVERTED;
        let mut targets = vec![pstr(&mcp_p)];
        if ext_p.is_file() {
            if !opts.dry_run {
                fs::remove_file(&ext_p)
                    .map_err(|e| format!("cannot remove {}: {e}", ext_p.display()))?;
            }
            rev = true;
            targets.push(pstr(&ext_p));
        }
        results.push(AgentResult {
            agent: disp_name.into(),
            detected: det_flag,
            status: if rev { STATUS_REVERTED } else { STATUS_CLEAN },
            targets,
        });
    }

    // 10. OpenCode
    let oc_dir = xdg.join("opencode");
    let oc_cfg = if oc_dir.join("opencode.jsonc").is_file() {
        oc_dir.join("opencode.jsonc")
    } else {
        oc_dir.join("opencode.json")
    };
    let oc_md = oc_dir.join("AGENTS.md");
    let det = env.has_bin("opencode") || oc_dir.is_dir();
    if should_run("opencode", det) {
        let mut rev = false;
        let mut targets = Vec::new();
        for cand in [oc_dir.join("opencode.jsonc"), oc_dir.join("opencode.json")] {
            if cand.is_file() {
                if remove_json_mcp_keys(&cand, "mcp", false, opts.dry_run)? == STATUS_REVERTED {
                    rev = true;
                }
                targets.push(pstr(&cand));
            }
        }
        if targets.is_empty() {
            targets.push(pstr(&oc_cfg));
        }
        if clean_rule_for("opencode", det, &oc_md)? {
            rev = true;
            targets.push(pstr(&oc_md));
        }
        results.push(AgentResult {
            agent: "opencode".into(),
            detected: det,
            status: if rev { STATUS_REVERTED } else { STATUS_CLEAN },
            targets,
        });
    } else {
        results.push(AgentResult {
            agent: "opencode".into(),
            detected: false,
            status: STATUS_SKIPPED,
            targets: vec![pstr(&oc_cfg)],
        });
    }

    // 11. OpenAI Codex CLI
    let codex_dir = env.dir_var("CODEX_HOME", home.join(".codex"));
    let codex_toml = codex_dir.join("config.toml");
    let codex_md = codex_dir.join("AGENTS.md");
    let det = env.has_bin("codex") || codex_dir.is_dir();
    if should_run("codex", det) {
        let mut rev = remove_toml_mcp(&codex_toml, opts.dry_run)? == STATUS_REVERTED;
        let mut targets = vec![pstr(&codex_toml)];
        if clean_rule_for("codex", det, &codex_md)? {
            rev = true;
            targets.push(pstr(&codex_md));
        }
        results.push(AgentResult {
            agent: "codex".into(),
            detected: det,
            status: if rev { STATUS_REVERTED } else { STATUS_CLEAN },
            targets,
        });
    } else {
        results.push(AgentResult {
            agent: "codex".into(),
            detected: false,
            status: STATUS_SKIPPED,
            targets: vec![pstr(&codex_toml)],
        });
    }

    // 12-15. Cursor, Windsurf, Zed, GitHub Copilot CLI
    let cur_dir = env.dir_var("CURSOR_CONFIG_DIR", home.join(".cursor"));
    let ws_dir = home.join(".codeium").join("windsurf");
    let zed_dir = xdg.join("zed");
    let cop_dir = env.dir_var("COPILOT_HOME", home.join(".copilot"));
    for (slug, det_flag, cfg_p, root_k) in [
        (
            "cursor",
            env.has_bin("cursor") || cur_dir.is_dir(),
            cur_dir.join("mcp.json"),
            "mcpServers",
        ),
        (
            "windsurf",
            env.has_bin("windsurf") || ws_dir.is_dir(),
            ws_dir.join("mcp_config.json"),
            "mcpServers",
        ),
        (
            "zed",
            env.has_bin("zed") || zed_dir.is_dir(),
            zed_dir.join("settings.json"),
            "context_servers",
        ),
        (
            "copilot",
            env.has_bin("copilot") || cop_dir.is_dir(),
            cop_dir.join("mcp-config.json"),
            "mcpServers",
        ),
    ] {
        if should_run(slug, det_flag) {
            let st = remove_json_mcp_keys(&cfg_p, root_k, false, opts.dry_run)?;
            results.push(AgentResult {
                agent: slug.into(),
                detected: det_flag,
                status: st,
                targets: vec![pstr(&cfg_p)],
            });
        } else {
            results.push(AgentResult {
                agent: slug.into(),
                detected: false,
                status: STATUS_SKIPPED,
                targets: vec![pstr(&cfg_p)],
            });
        }
    }

    // 16-18. VS Code globalStorage agents: Cline, Roo Code, Kilo Code
    let gs_roots = vscode_global_storage_roots(env);
    let kilo_standalone = xdg.join("kilo").join("mcp.json");
    let gs_agents: [(&str, &str, &str, Option<&Path>); 3] = [
        (
            "cline",
            "saoudrizwan.claude-dev",
            "cline_mcp_settings.json",
            None,
        ),
        (
            "roo-code",
            "rooveterinaryinc.roo-cline",
            "mcp_settings.json",
            None,
        ),
        (
            "kilo",
            "kilocode.kilo-code",
            "mcp_settings.json",
            Some(&kilo_standalone),
        ),
    ];
    for (slug, ext_id, fname, standalone) in gs_agents {
        let mut targets: Vec<PathBuf> = gs_roots
            .iter()
            .map(|gr| gr.join(ext_id))
            .filter(|d| d.is_dir())
            .map(|d| d.join("settings").join(fname))
            .collect();
        if let Some(sa) = standalone
            && (sa.parent().is_some_and(Path::is_dir) || sa.is_file() || env.has_bin(slug))
        {
            targets.push(sa.to_path_buf());
        }
        let dot_fallback = home.join(format!(".{slug}")).join(fname);
        if (dot_fallback.is_file() || dot_fallback.parent().is_some_and(Path::is_dir))
            && !targets.contains(&dot_fallback)
        {
            targets.push(dot_fallback.clone());
        }
        let det = !targets.is_empty() || env.has_bin(slug);
        if should_run(slug, det) {
            if targets.is_empty() {
                targets.push(match standalone {
                    Some(sa) => sa.to_path_buf(),
                    None => dot_fallback,
                });
            }
            let mut rev = false;
            for t in &targets {
                if remove_json_mcp_keys(t, "mcpServers", false, opts.dry_run)? == STATUS_REVERTED {
                    rev = true;
                }
            }
            results.push(AgentResult {
                agent: slug.into(),
                detected: det,
                status: if rev { STATUS_REVERTED } else { STATUS_CLEAN },
                targets: targets.iter().map(|p| pstr(p.as_path())).collect(),
            });
        } else {
            results.push(AgentResult {
                agent: slug.into(),
                detected: false,
                status: STATUS_SKIPPED,
                targets: Vec::new(),
            });
        }
    }

    // 19. Continue
    let cont_dir = home.join(".continue");
    let cont_file = cont_dir.join("mcpServers").join("hyperdrive.json");
    let det = cont_dir.is_dir() || cont_file.is_file();
    if should_run("continue", det) {
        let st = remove_json_mcp_keys(&cont_file, "mcpServers", true, opts.dry_run)?;
        results.push(AgentResult {
            agent: "continue".into(),
            detected: det,
            status: st,
            targets: vec![pstr(&cont_file)],
        });
    } else {
        results.push(AgentResult {
            agent: "continue".into(),
            detected: false,
            status: STATUS_SKIPPED,
            targets: vec![pstr(&cont_file)],
        });
    }

    // 20. Goose
    let goose_dir = xdg.join("goose");
    let goose_yaml = goose_dir.join("config.yaml");
    let det = env.has_bin("goose") || goose_dir.is_dir();
    if should_run("goose", det) {
        let st = remove_yaml_mcp(&goose_yaml, "extensions:", opts.dry_run)?;
        results.push(AgentResult {
            agent: "goose".into(),
            detected: det,
            status: st,
            targets: vec![pstr(&goose_yaml)],
        });
    } else {
        results.push(AgentResult {
            agent: "goose".into(),
            detected: false,
            status: STATUS_SKIPPED,
            targets: vec![pstr(&goose_yaml)],
        });
    }

    // 21-27. Standard JSON MCP agents: Amp, Kiro, Qwen, Droid, Devin, Qoder, Kimi
    let qwen_dir = env.dir_var("QWEN_HOME", home.join(".qwen"));
    let qoder_dir = env.dir_var("QODER_CONFIG_DIR", home.join(".qoder"));
    let kimi_dir = env.dir_var("KIMI_CODE_HOME", home.join(".kimi-code"));
    let std_agents: [(&str, &str, PathBuf, PathBuf, &str); 7] = [
        (
            "amp",
            "amp",
            xdg.join("amp"),
            xdg.join("amp").join("settings.json"),
            "amp.mcpServers",
        ),
        (
            "kiro",
            "kiro",
            home.join(".kiro"),
            home.join(".kiro").join("settings").join("mcp.json"),
            "mcpServers",
        ),
        (
            "qwen",
            "qwen",
            qwen_dir.clone(),
            qwen_dir.join("settings.json"),
            "mcpServers",
        ),
        (
            "droid",
            "droid",
            home.join(".factory"),
            home.join(".factory").join("mcp.json"),
            "mcpServers",
        ),
        (
            "devin",
            "devin",
            xdg.join("devin"),
            xdg.join("devin").join("mcp.json"),
            "mcpServers",
        ),
        (
            "qoder",
            "qodercli",
            qoder_dir.clone(),
            qoder_dir.join("mcp.json"),
            "mcpServers",
        ),
        (
            "kimi",
            "kimi",
            kimi_dir.clone(),
            kimi_dir.join("mcp.json"),
            "mcpServers",
        ),
    ];
    for (slug, bin_name, cfg_dir, cfg_file, root_key) in &std_agents {
        let det = env.has_bin(bin_name) || cfg_dir.is_dir() || cfg_file.is_file();
        if should_run(slug, det) {
            let st = remove_json_mcp_keys(cfg_file, root_key, false, opts.dry_run)?;
            results.push(AgentResult {
                agent: (*slug).into(),
                detected: det,
                status: st,
                targets: vec![pstr(cfg_file)],
            });
        } else {
            results.push(AgentResult {
                agent: (*slug).into(),
                detected: false,
                status: STATUS_SKIPPED,
                targets: vec![pstr(cfg_file)],
            });
        }
    }

    Ok(RevertSummary {
        dry_run: opts.dry_run,
        results,
        rules,
        removed_links: Vec::new(),
    })
}

/// Best effort: asks the helper to enable the Tier 2 content index. Never fails setup.
fn request_content_index() -> J {
    let reply = crate::client::HelperClient::connect_or_spawn()
        .and_then(|mut c| c.request(json!({"op": "grep_index", "action": "on", "wait": false})));
    match reply {
        Ok(v) if v["ok"] == true => jobj(vec![
            ("ok", J::Bool(true)),
            ("status", js(v["status"].as_str().unwrap_or("requested"))),
        ]),
        Ok(v) => jobj(vec![
            ("ok", J::Bool(false)),
            (
                "error",
                js(v["message"]
                    .as_str()
                    .or_else(|| v["error"].as_str())
                    .unwrap_or("grep_index failed")),
            ),
        ]),
        Err(e) => jobj(vec![("ok", J::Bool(false)), ("error", js(&e))]),
    }
}

fn is_broken_pipe_io(e: &io::Error) -> bool {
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

fn write_writer_checked(out: &mut impl Write, text: &str) -> Result<bool, String> {
    match out.write_all(text.as_bytes()) {
        Ok(()) => {}
        Err(e) if is_broken_pipe_io(&e) => return Ok(false),
        Err(e) => return Err(e.to_string()),
    }
    match out.flush() {
        Ok(()) => Ok(true),
        Err(e) if is_broken_pipe_io(&e) => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

fn write_stdout_checked(text: &str) -> Result<bool, String> {
    let mut out = io::stdout().lock();
    write_writer_checked(&mut out, text)
}

fn writeln_stdout_checked(line: &str) -> Result<bool, String> {
    let mut out = io::stdout().lock();
    write_writer_checked(&mut out, &format!("{line}\n"))
}

/// Resolves the invoked `hyp`/`hd` binary path, preserving a Unix symlink invocation path
/// (like `~/.local/bin/hyp -> /path/to/hyp`) whose canonical target matches `current_exe()`.
fn invoked_exe_path() -> Option<PathBuf> {
    let real = env::current_exe()
        .ok()
        .map(crate::client::strip_verbatim_prefix);
    #[cfg(unix)]
    if let Some(arg0) = env::args_os().next().map(PathBuf::from)
        && arg0.components().count() > 1
        && is_hd_or_hyp(&arg0)
        && fs::symlink_metadata(&arg0).is_ok()
        && let (Some(r), Ok(a_canon)) = (&real, fs::canonicalize(&arg0))
        && fs::canonicalize(r).ok().as_ref() == Some(&a_canon)
    {
        return Some(crate::client::strip_verbatim_prefix(arg0));
    }
    real
}

/// `hd revert` / `hyp revert` / `hyp setup --revert` entry point.
pub fn run_revert(_prog: &str, opts: &RevertOpts) -> Result<i32, String> {
    let exe = invoked_exe_path();
    let mut senv = SetupEnv::from_process()?;
    senv.hyp_bin = detect_hyp_bin(&senv, exe.as_deref());
    let override_var = env::var("HYPERDRIVE_MCP").ok();
    senv.mcp_bin =
        detect_mcp_bin(&senv, exe.as_deref(), override_var.as_deref()).unwrap_or_default();

    let mut summary = revert_with_env(&senv, opts)?;
    if opts.agents.is_empty() {
        summary.removed_links = remove_cli_links(&senv, exe.as_deref(), opts.dry_run);
    }

    if opts.json {
        let _ = writeln_stdout_checked(&py_dumps(&summary.to_json()))?;
        return Ok(0);
    }

    if !writeln_stdout_checked(&format!(
        "Hyperdrive agent revert: {} reverted, {} already clean ({} supported){}",
        summary.reverted_count(),
        summary.clean_count(),
        summary.results.len(),
        if opts.dry_run {
            " [dry run, nothing written]"
        } else {
            ""
        }
    ))? {
        return Ok(0);
    }
    for r in &summary.results {
        if (r.status == STATUS_REVERTED || (!opts.agents.is_empty() && r.status != STATUS_SKIPPED))
            && !writeln_stdout_checked(&format!(
                "  [OK] {:<18} -> {:<18} ({})",
                r.agent,
                r.status,
                r.targets.join(", ")
            ))?
        {
            return Ok(0);
        }
    }
    for r in &summary.rules {
        if r.status == STATUS_REVERTED
            && !writeln_stdout_checked(&format!(
                "  [OK] rules {:<12} -> {:<18} ({})",
                r.agent,
                r.status,
                r.targets.join(", ")
            ))?
        {
            return Ok(0);
        }
    }
    if !summary.removed_links.is_empty() {
        let _ = writeln_stdout_checked(&format!(
            "  removed CLI links: {}",
            summary.removed_links.join(", ")
        ))?;
    }
    Ok(0)
}

/// `hd setup` / `hyp setup` entry point.
pub fn run_setup(prog: &str, opts: &SetupOpts) -> Result<i32, String> {
    if opts.revert {
        return run_revert(prog, &opts.to_revert_opts());
    }
    if opts.print_rules {
        let _ = write_stdout_checked(HYP_RULES_BLOCK)?;
        return Ok(0);
    }
    let exe = invoked_exe_path();
    let mut senv = SetupEnv::from_process()?;
    senv.hyp_bin = detect_hyp_bin(&senv, exe.as_deref());
    let override_var = env::var("HYPERDRIVE_MCP").ok();
    let mcp = detect_mcp_bin(&senv, exe.as_deref(), override_var.as_deref());
    let mcp_found = mcp.is_some();
    senv.mcp_bin = match mcp {
        Some(m) => m,
        None if opts.dry_run => {
            let _ = writeln!(
                io::stderr().lock(),
                "{prog} setup: warning: hyperdrive-mcp not found; dry run uses the placeholder '{MCP_PLACEHOLDER}'"
            );
            MCP_PLACEHOLDER.to_owned()
        }
        None => {
            return Err(format!(
                "setup: hyperdrive-mcp binary not found next to {prog}, on PATH or in standard install locations (set HYPERDRIVE_MCP=/path/to/hyperdrive-mcp)"
            ));
        }
    };

    let summary = setup_with_env(&senv, opts)?;
    let (sibling, cli_links) = ensure_cli_links(&senv, exe.as_deref(), opts.dry_run);
    let content = if !opts.content_index {
        None
    } else if opts.dry_run {
        Some(jobj(vec![
            ("ok", J::Bool(false)),
            ("status", js("skipped_dry_run")),
        ]))
    } else {
        Some(request_content_index())
    };

    if opts.json {
        let mut j = summary.to_json();
        if let J::Obj(pairs) = &mut j {
            pairs.push(("hyperdrive_mcp_found".into(), J::Bool(mcp_found)));
            pairs.push(("sibling_link".into(), js(&sibling)));
            if !cli_links.is_empty() {
                pairs.push((
                    "cli_links".into(),
                    jobj(cli_links.iter().map(|(k, v)| (k.as_str(), js(v))).collect()),
                ));
            }
            if let Some(c) = &content {
                pairs.push(("content_index".into(), c.clone()));
            }
        }
        let _ = writeln_stdout_checked(&py_dumps(&j))?;
        return Ok(0);
    }

    if !writeln_stdout_checked(&format!(
        "Hyperdrive agent setup: {}/{} agents configured (mcp={}){}",
        summary.configured_count(),
        summary.results.len(),
        summary.mcp_bin,
        if opts.dry_run {
            " [dry run, nothing written]"
        } else {
            ""
        }
    ))? {
        return Ok(0);
    }
    for r in &summary.results {
        if r.status != STATUS_SKIPPED
            && !writeln_stdout_checked(&format!(
                "  [OK] {:<18} -> {:<18} ({})",
                r.agent,
                r.status,
                r.targets.join(", ")
            ))?
        {
            return Ok(0);
        }
    }
    if !writeln_stdout_checked(&format!("  hd/hyp sibling link: {sibling}"))? {
        return Ok(0);
    }
    if !cli_links.is_empty() {
        let desc: Vec<String> = cli_links.iter().map(|(k, v)| format!("{k}={v}")).collect();
        if !writeln_stdout_checked(&format!("  cli links: {}", desc.join(", ")))? {
            return Ok(0);
        }
    }
    for r in &summary.rules {
        if !writeln_stdout_checked(&format!(
            "  [OK] rules {:<12} -> {:<18} ({})",
            r.agent,
            r.status,
            r.targets.join(", ")
        ))? {
            return Ok(0);
        }
    }
    if let Some(J::Obj(c)) = &content {
        let field = |k: &str| match obj_get(c, k) {
            Some(J::Str(s)) => s.clone(),
            _ => String::new(),
        };
        let line = if obj_get(c, "ok") == Some(&J::Bool(true)) {
            format!("  content index: on (status={})", field("status"))
        } else if !field("status").is_empty() {
            format!("  content index: {}", field("status"))
        } else {
            format!("  content index: not enabled ({})", field("error"))
        };
        let _ = writeln_stdout_checked(&line)?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const MCP: &str = "/opt/hd test/bin/hyperdrive-mcp";
    const HYP: &str = "/opt/hd test/bin/hyp";

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let p = env::temp_dir().join(format!(
                "hd-setup-{tag}-{}-{}-{nanos}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn test_env(home: &Path) -> SetupEnv {
        SetupEnv {
            os: HostOs::current(),
            home: home.to_path_buf(),
            xdg_config: home.join(".config"),
            vars: HashMap::new(),
            path_dirs: Vec::new(),
            system_bin_dirs: Vec::new(),
            hyp_bin: HYP.into(),
            mcp_bin: MCP.into(),
        }
    }

    fn opts(all: bool, dry_run: bool, agents: &[&str]) -> SetupOpts {
        SetupOpts {
            all,
            agents: agents.iter().map(|s| s.to_string()).collect(),
            dry_run,
            ..SetupOpts::default()
        }
    }

    fn argv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    fn snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.insert(p.clone(), fs::read(&p).unwrap());
                }
            }
        }
        out
    }

    fn result<'a>(s: &'a SetupSummary, agent: &str) -> &'a AgentResult {
        s.results.iter().find(|r| r.agent == agent).unwrap()
    }

    /// Reads with universal newlines (files are CRLF on Windows, like Python's text mode).
    fn text(p: impl AsRef<Path>) -> Result<String, String> {
        read_text(p.as_ref())
    }

    fn read_json(p: &Path) -> serde_json::Value {
        serde_json::from_slice(&fs::read(p).unwrap())
            .unwrap_or_else(|e| panic!("{} is not JSON: {e}", p.display()))
    }

    #[cfg(unix)]
    fn make_exec(p: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(not(unix))]
    fn make_exec(_p: &Path) {}

    #[test]
    fn all_agents_on_empty_home_then_idempotent() {
        let tmp = TempDir::new("all");
        let env = test_env(&tmp.0);
        let s1 = setup_with_env(&env, &opts(true, false, &[])).unwrap();
        assert_eq!(s1.results.len(), 27);
        assert_eq!(s1.configured_count(), 27);
        for r in &s1.results {
            assert_eq!(r.status, STATUS_UPDATED, "{}", r.agent);
            assert!(!r.targets.is_empty(), "{}", r.agent);
            for t in &r.targets {
                let p = Path::new(t);
                assert!(p.is_file(), "{} missing {t}", r.agent);
                let text = text(p).unwrap();
                match p.extension().and_then(|e| e.to_str()) {
                    Some("json" | "jsonc") => {
                        read_json(p);
                    }
                    Some("toml") => {
                        assert_eq!(text.matches("[mcp_servers.hyperdrive]").count(), 1, "{t}");
                        assert!(text.contains(&format!("command = \"{MCP}\"\n")), "{t}");
                        assert!(text.contains("args = [\"--stdio\"]\n"), "{t}");
                    }
                    Some("yaml") => {
                        assert_eq!(text.matches("\n  hyperdrive:\n").count(), 1, "{t}");
                        assert!(text.contains(MCP), "{t}");
                    }
                    Some("ts") => {
                        assert!(text.contains(&format!(
                            "const HYP_BIN = process.env.HYP_BIN || \"{HYP}\";\n"
                        )));
                        assert!(text.contains("name: \"hyp_grep\""));
                        assert!(text.contains("name: \"hyp_find\""));
                    }
                    Some("md") => {
                        assert!(text.contains(HYP_RULES_START), "{t}");
                        assert!(text.contains("hyp g 'A|B'"), "{t}");
                    }
                    other => panic!("unexpected target type {other:?} for {t}"),
                }
            }
        }
        // Spot-check entry shapes.
        let claude = read_json(&tmp.0.join(".claude.json"));
        assert_eq!(
            claude["mcpServers"]["hyperdrive"],
            serde_json::json!({"type": "stdio", "command": MCP, "args": ["--stdio"]})
        );
        let oc = read_json(&tmp.0.join(".config/opencode/opencode.json"));
        assert_eq!(oc["$schema"], "https://opencode.ai/config.json");
        assert_eq!(
            oc["mcp"]["hyperdrive"]["command"],
            serde_json::json!([MCP, "--stdio"])
        );
        let zed = read_json(&tmp.0.join(".config/zed/settings.json"));
        assert_eq!(zed["context_servers"]["hyperdrive"]["command"]["path"], MCP);
        let amp = read_json(&tmp.0.join(".config/amp/settings.json"));
        assert_eq!(amp["amp.mcpServers"]["hyperdrive"]["command"], MCP);
        let omp = result(&s1, "oh-my-pi (omp)");
        assert!(omp.targets[1].ends_with("hyperdrive-omp.ts"));
        assert_eq!(text(&omp.targets[1]).unwrap(), build_pi_extension_ts(HYP));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &str| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&omp.targets[1]), 0o644);
            assert_eq!(mode(&omp.targets[0]), 0o600);
        }

        let before = snapshot(&tmp.0);
        let s2 = setup_with_env(&env, &opts(true, false, &[])).unwrap();
        assert_eq!(s2.results.len(), 27);
        for r in &s2.results {
            assert_eq!(r.status, STATUS_ALREADY, "{}", r.agent);
        }
        assert_eq!(s2.configured_count(), 27);
        assert_eq!(
            before,
            snapshot(&tmp.0),
            "second run must not change any byte"
        );
        let names: Vec<_> = s1.results.iter().map(|r| r.agent.as_str()).collect();
        let mut expected: Vec<_> = AGENT_SLUGS.to_vec();
        expected[7] = "oh-my-pi (omp)";
        assert_eq!(names, expected);
    }

    #[test]
    fn existing_settings_are_preserved() {
        let tmp = TempDir::new("preserve");
        let home = &tmp.0;
        let env = test_env(home);
        fs::write(
            home.join(".claude.json"),
            r#"{"zeta": 1, "mcpServers": {"other": {"command": "x", "args": []}}, "alpha": {"n": 1.50}}"#,
        )
        .unwrap();
        let oc_dir = home.join(".config/opencode");
        fs::create_dir_all(&oc_dir).unwrap();
        fs::write(
            oc_dir.join("opencode.jsonc"),
            "// top\n{\n  \"theme\": \"dark\", // c\n  /* b */ \"url\": \"http://a//b\",\n  \"mcp\": {\"keep\": {\"type\": \"local\", \"command\": [\"k\"],},},\n}\n",
        )
        .unwrap();
        let codex = home.join(".codex");
        fs::create_dir_all(&codex).unwrap();
        fs::write(
            codex.join("config.toml"),
            "model = \"o3\"\n\n[mcp_servers.other]\ncommand = \"o\"\n\n[mcp_servers.hyperdrive]\ncommand = \"/old/mcp\"\nargs = []\n\n[profiles.x]\nmodel = \"y\"\n",
        )
        .unwrap();
        let hermes = home.join(".hermes");
        fs::create_dir_all(&hermes).unwrap();
        fs::write(
            hermes.join("config.yaml"),
            "model: x\nmcp_servers:\n  github:\n    command: gh\nother: 1\n",
        )
        .unwrap();

        let s = setup_with_env(&env, &opts(false, false, &[])).unwrap();
        for a in ["claude", "opencode", "codex", "hermes"] {
            assert_eq!(result(&s, a).status, STATUS_UPDATED, "{a}");
            assert!(result(&s, a).detected, "{a}");
        }
        assert_eq!(s.configured_count(), 4);

        let claude_text = text(home.join(".claude.json")).unwrap();
        let keys: Vec<_> = [
            "\"zeta\"",
            "\"mcpServers\"",
            "\"other\"",
            "\"hyperdrive\"",
            "\"alpha\"",
        ]
        .iter()
        .map(|k| claude_text.find(k).unwrap())
        .collect();
        assert!(
            keys.windows(2).all(|w| w[0] < w[1]),
            "key order kept: {claude_text}"
        );
        assert!(claude_text.contains("\"n\": 1.5\n"));
        let claude = read_json(&home.join(".claude.json"));
        assert_eq!(claude["zeta"], 1);
        assert_eq!(claude["mcpServers"]["other"]["command"], "x");
        assert_eq!(claude["mcpServers"]["hyperdrive"]["command"], MCP);

        let r_oc = result(&s, "opencode");
        assert!(r_oc.targets[0].ends_with("opencode.jsonc"));
        let oc = read_json(&oc_dir.join("opencode.jsonc"));
        assert_eq!(oc["theme"], "dark");
        assert_eq!(oc["url"], "http://a//b");
        assert_eq!(oc["mcp"]["keep"]["command"], serde_json::json!(["k"]));
        assert_eq!(oc["mcp"]["hyperdrive"]["enabled"], true);

        let toml = text(codex.join("config.toml")).unwrap();
        assert_eq!(
            toml,
            format!(
                "model = \"o3\"\n\n[mcp_servers.other]\ncommand = \"o\"\n\n[mcp_servers.hyperdrive]\ncommand = \"{MCP}\"\nargs = [\"--stdio\"]\n[profiles.x]\nmodel = \"y\"\n"
            )
        );
        let yaml = text(hermes.join("config.yaml")).unwrap();
        assert_eq!(
            yaml,
            format!(
                "model: x\nmcp_servers:\n  hyperdrive:\n    command: {MCP}\n    args:\n      - --stdio\n    enabled: true\n  github:\n    command: gh\nother: 1\n"
            )
        );

        let before = snapshot(home);
        let s2 = setup_with_env(&env, &opts(false, false, &[])).unwrap();
        assert!(
            s2.results
                .iter()
                .all(|r| r.status == STATUS_ALREADY || r.status == STATUS_SKIPPED),
            "{:?}",
            s2.results
        );
        assert_eq!(before, snapshot(home));
    }

    #[test]
    fn dry_run_writes_nothing() {
        let tmp = TempDir::new("dry");
        let env = test_env(&tmp.0);
        fs::create_dir_all(tmp.0.join(".codex")).unwrap();
        let before = snapshot(&tmp.0);
        let s = setup_with_env(&env, &opts(true, true, &[])).unwrap();
        assert!(s.dry_run);
        assert_eq!(s.results.len(), 27);
        assert!(s.results.iter().all(|r| r.status == STATUS_UPDATED));
        assert_eq!(before, snapshot(&tmp.0));
        assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 1, "only .codex");
        assert_eq!(fs::read_dir(tmp.0.join(".codex")).unwrap().count(), 0);
    }

    #[test]
    fn detection_and_agent_selection() {
        let tmp = TempDir::new("detect");
        let home = &tmp.0;
        let mut env = test_env(home);
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(home.join(".config/zed")).unwrap();

        // A `gemini` executable on PATH counts as installed.
        let bin = home.join("pathbin");
        fs::create_dir_all(&bin).unwrap();
        let gemini = bin.join(exe_name("gemini"));
        fs::write(&gemini, "#!/bin/sh\n").unwrap();
        make_exec(&gemini);
        env.path_dirs = vec![bin];

        let s = setup_with_env(&env, &opts(false, false, &[])).unwrap();
        let configured: Vec<_> = s
            .results
            .iter()
            .filter(|r| r.status != STATUS_SKIPPED)
            .map(|r| r.agent.as_str())
            .collect();
        assert_eq!(configured, ["gemini", "codex", "zed"]);
        assert!(
            s.results
                .iter()
                .all(|r| r.detected == (r.status != STATUS_SKIPPED))
        );
        assert!(!home.join(".claude.json").exists());

        // --agent selects only that agent, even when not detected.
        let tmp2 = TempDir::new("select");
        let env2 = test_env(&tmp2.0);
        let s = setup_with_env(&env2, &opts(false, false, &["codex"])).unwrap();
        let configured: Vec<_> = s
            .results
            .iter()
            .filter(|r| r.status != STATUS_SKIPPED)
            .map(|r| (r.agent.as_str(), r.detected))
            .collect();
        assert_eq!(configured, [("codex", false)]);
        assert!(tmp2.0.join(".codex/config.toml").is_file());

        // The `oh-my-pi` alias selects omp.
        let s = setup_with_env(&env2, &opts(false, true, &["oh-my-pi"])).unwrap();
        assert_eq!(result(&s, "oh-my-pi (omp)").status, STATUS_UPDATED);
        assert_eq!(s.configured_count(), 1);

        let err = parse_setup_args(&argv(&["--agent", "nope"])).unwrap_err();
        assert!(
            err.contains("unknown agent 'nope'") && err.contains("codex"),
            "{err}"
        );
    }

    #[test]
    fn env_overrides_redirect_targets() {
        let tmp = TempDir::new("envvars");
        let mut env = test_env(&tmp.0);
        let codex_home = tmp.0.join("elsewhere/codex");
        env.vars.insert(
            "CODEX_HOME".into(),
            codex_home.to_string_lossy().into_owned(),
        );
        env.vars.insert("PI_CONFIG_DIR".into(), ".omp-alt".into());
        env.vars.insert("GROK_HOME".into(), String::new()); // empty counts as unset
        let s = setup_with_env(&env, &opts(false, true, &["codex", "omp", "grok"])).unwrap();
        assert_eq!(
            result(&s, "codex").targets,
            [pstr(&codex_home.join("config.toml"))]
        );
        assert_eq!(
            result(&s, "oh-my-pi (omp)").targets[0],
            pstr(&tmp.0.join(".omp-alt/agent/mcp.json"))
        );
        assert_eq!(
            result(&s, "grok").targets,
            [pstr(&tmp.0.join(".grok/AGENTS.md"))]
        );
        env.vars.insert("HYP_GROK_MCP".into(), "1".into());
        let s_mcp = setup_with_env(&env, &opts(false, true, &["grok"])).unwrap();
        assert_eq!(
            result(&s_mcp, "grok").targets,
            [pstr(&tmp.0.join(".grok/config.toml"))]
        );
    }

    #[test]
    fn invalid_json_aborts_without_writing() {
        let tmp = TempDir::new("badjson");
        let env = test_env(&tmp.0);
        fs::write(tmp.0.join(".claude.json"), "{\"a\": [1,, 2]}").unwrap();
        let err = setup_with_env(&env, &opts(false, false, &["claude"])).unwrap_err();
        assert!(err.contains(".claude.json"), "{err}");
        assert_eq!(
            text(tmp.0.join(".claude.json")).unwrap(),
            "{\"a\": [1,, 2]}"
        );
    }

    #[test]
    fn jsonc_stripper_keeps_strings() {
        let src = "{\n  // line\n  \"url\": \"http://x//y\", /* block */\n  \"s\": \"a /* not */ b, }\",\n  \"e\": \"q\\\"//x\",\n  \"arr\": [1, 2,\n  ],\n}";
        let cleaned = strip_jsonc_comments(src);
        let v: serde_json::Value = serde_json::from_str(&cleaned).unwrap();
        assert_eq!(v["url"], "http://x//y");
        assert_eq!(v["s"], "a /* not */ b, }");
        assert_eq!(v["e"], "q\"//x");
        assert_eq!(v["arr"], serde_json::json!([1, 2]));
        let J::Obj(pairs) = parse_json(&cleaned).unwrap() else {
            panic!("object expected");
        };
        let keys: Vec<_> = pairs.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["url", "s", "e", "arr"]);
    }

    #[test]
    fn json_round_trip_matches_python_dumps() {
        let src = r#"{"b": [], "a": {}, "u": "caf\u00e9 \ud83d\ude00 \u007f", "n": [1.50, 1e5, 1E-7, 0.0001, 1e16, -0, -0.0, 12345678901234567890123, 2.5e-3, 1e999], "t": true, "z": null, "b": 2}"#;
        let v = parse_json(src).unwrap();
        assert_eq!(
            py_dumps(&v),
            "{\n  \"b\": 2,\n  \"a\": {},\n  \"u\": \"caf\\u00e9 \\ud83d\\ude00 \\u007f\",\n  \"n\": [\n    1.5,\n    100000.0,\n    1e-07,\n    0.0001,\n    1e+16,\n    0,\n    -0.0,\n    12345678901234567890123,\n    0.0025,\n    Infinity\n  ],\n  \"t\": true,\n  \"z\": null\n}"
        );
        assert!(parse_json("{\"a\": 1,}").is_err());
        assert!(parse_json("[1] x").is_err());
        assert!(parse_json("{\"a\": \"tab\there\"}").is_err());
        assert_eq!(py_json_str("C:\\Users\\a\"b"), "\"C:\\\\Users\\\\a\\\"b\"");
        let a = parse_json(r#"{"x": 1, "y": [true]}"#).unwrap();
        let b = parse_json(r#"{"y": [true], "x": 1.0}"#).unwrap();
        assert_eq!(a, b, "dict equality ignores key order, like Python");
    }

    #[test]
    fn toml_and_yaml_upserts_follow_python() {
        let tmp = TempDir::new("toml");
        let p = tmp.0.join("c.toml");
        let header = "[mcp_servers.hyperdrive]";
        let lines = ["command = \"m\"".to_owned()];
        fs::write(&p, "a = 1").unwrap();
        assert_eq!(
            upsert_toml_mcp(&p, header, &lines, false).unwrap(),
            STATUS_UPDATED
        );
        assert_eq!(
            text(&p).unwrap(),
            "a = 1\n\n[mcp_servers.hyperdrive]\ncommand = \"m\"\n"
        );
        assert_eq!(
            upsert_toml_mcp(&p, header, &lines, false).unwrap(),
            STATUS_ALREADY
        );
        // CRLF files are read with universal newlines, like Python.
        fs::write(&p, "[mcp_servers.hyperdrive]  \r\ncommand = \"m\"\r\n").unwrap();
        assert_eq!(
            upsert_toml_mcp(&p, header, &lines, true).unwrap(),
            STATUS_UPDATED
        );

        assert_eq!(
            find_line_pattern("x\nmcp_servers:  \n  a", "mcp_servers:"),
            Some(16)
        );
        assert_eq!(
            find_line_pattern("x\nmcp_servers:\n\n  a", "mcp_servers:"),
            Some(15)
        );
        assert_eq!(
            find_line_pattern("x\nmcp_servers:", "mcp_servers:"),
            Some(14)
        );
        assert_eq!(
            find_line_pattern("x\nmcp_servers: []\n", "mcp_servers:"),
            None
        );
        assert_eq!(find_line_pattern(" mcp_servers:\n", "mcp_servers:"), None);

        let g = tmp.0.join("goose.yaml");
        fs::write(&g, "extensions:").unwrap();
        assert_eq!(
            upsert_yaml_goose_mode(&g, "m", false, false, false).unwrap(),
            STATUS_UPDATED
        );
        let text = text(&g).unwrap();
        assert!(text.starts_with("extensions:\n  hyperdrive:\n"), "{text}");
        assert_eq!(
            upsert_yaml_goose_mode(&g, "m", false, false, false).unwrap(),
            STATUS_ALREADY
        );
    }

    #[test]
    fn parse_setup_args_flags() {
        assert_eq!(parse_setup_args(&[]).unwrap(), Some(SetupOpts::default()));
        assert_eq!(
            parse_setup_args(&argv(&["--agents"])).unwrap(),
            Some(SetupOpts::default())
        );
        assert_eq!(parse_setup_args(&argv(&["-h"])).unwrap(), None);
        assert_eq!(parse_setup_args(&argv(&["--all", "--help"])).unwrap(), None);
        let o = parse_setup_args(&argv(&[
            "--agents",
            "--all",
            "--agent",
            "Codex",
            "--agent=oh-my-pi",
            "--content-index",
            "--dry-run",
            "--json",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(
            o,
            SetupOpts {
                all: true,
                agents: vec!["codex".into(), "oh-my-pi".into()],
                content_index: true,
                dry_run: true,
                json: true,
                ..SetupOpts::default()
            }
        );
        let o = parse_setup_args(&argv(&["--rules", "--print-rules"]))
            .unwrap()
            .unwrap();
        assert!(o.rules && o.print_rules);
        let u = parse_setup_args(&argv(&["--mcp-unified", "--slim-tools"]))
            .unwrap()
            .unwrap();
        assert!(u.mcp_unified && u.slim_tools && !u.no_exec);
        let u2 = parse_setup_args(&argv(&["--unified", "--no-exec"]))
            .unwrap()
            .unwrap();
        assert!(u2.mcp_unified && !u2.slim_tools && u2.no_exec);
        assert!(parse_setup_args(&argv(&["--agent"])).is_err());
        assert!(parse_setup_args(&argv(&["--agent=bogus"])).is_err());
        assert!(parse_setup_args(&argv(&["--bogus"])).is_err());
        assert!(parse_setup_args(&argv(&["claude"])).is_err());
    }

    #[test]
    fn rules_card_is_a_compact_one_turn_idiom_card_under_80_tokens() {
        let inner: Vec<&str> = HYP_RULES_BLOCK
            .strip_prefix(&format!("{HYP_RULES_START}\n"))
            .and_then(|s| s.strip_suffix(&format!("{HYP_RULES_END}\n")))
            .unwrap()
            .lines()
            .collect();
        assert_eq!(inner.len(), 3, "{inner:?}");
        // Measured 78 o200k_base inner tokens (277 B total, 241 B inner).
        assert!(
            HYP_RULES_BLOCK.len() <= 296,
            "{} bytes",
            HYP_RULES_BLOCK.len()
        );
        for idiom in [
            "Use hyp",
            "1-call batch",
            "not rg/grep/find/du/--help",
            "exact/eof=full",
            "skip Read",
            "hyp g 'A|B' [DIR..] [-.] hidden",
            "slice f#S|f:a-b.. (no sed)",
            "blast S",
            "sizes; g -c",
            "patch (f.. --old A --new B)+|rename Old New (code-only)",
            "--verify 'CMD'",
            "brief",
            "run -- CMD",
            "trace",
            "impact",
        ] {
            assert!(HYP_RULES_BLOCK.contains(idiom), "{idiom}");
        }
        assert!(
            !HYP_RULES_BLOCK.contains("; FILE"),
            "avoid ambiguous trailing FILE verb in rule card: {HYP_RULES_BLOCK}"
        );
        assert!(
            !HYP_RULES_BLOCK.contains("PAT D "),
            "avoid single-letter D placeholder in rule card: {HYP_RULES_BLOCK}"
        );
        assert!(
            !HYP_RULES_BLOCK.contains("map"),
            "avoid speculative Turn-1 hyp map calls in rule card: {HYP_RULES_BLOCK}"
        );
    }

    #[test]
    fn rules_text_upsert_is_idempotent_and_replaces_old_cards() {
        assert_eq!(upsert_rules_text("").unwrap(), HYP_RULES_BLOCK);
        let added = upsert_rules_text("# Mine\nkeep").unwrap();
        assert_eq!(added, format!("# Mine\nkeep\n\n{HYP_RULES_BLOCK}"));
        assert_eq!(upsert_rules_text(&added), None);
        let old = format!("a\n{HYP_RULES_START}\nold card\n{HYP_RULES_END}\nb\n");
        let fixed = upsert_rules_text(&old).unwrap();
        assert_eq!(fixed, format!("a\n{HYP_RULES_BLOCK}b\n"));
        assert_eq!(fixed.matches(HYP_RULES_START).count(), 1);
        assert_eq!(upsert_rules_text(&fixed), None);
    }

    #[test]
    fn rules_flag_writes_cards_only_for_configured_agents_and_only_once() {
        let tmp = TempDir::new("rules");
        let home = &tmp.0;
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".gemini").join("config")).unwrap();
        fs::write(home.join(".claude").join("CLAUDE.md"), "# my rules\n").unwrap();
        let env = test_env(home);

        let plain = setup_with_env(&env, &opts(false, false, &[])).unwrap();
        assert!(plain.rules.is_empty());
        assert!(!home.join(".gemini").join("GEMINI.md").exists());

        let mut o = opts(false, false, &[]);
        o.rules = true;
        let dry = setup_with_env(
            &env,
            &SetupOpts {
                dry_run: true,
                ..o.clone()
            },
        )
        .unwrap();
        assert!(dry.rules.iter().all(|r| r.status == STATUS_UPDATED));
        assert!(!home.join(".gemini").join("GEMINI.md").exists());

        let s = setup_with_env(&env, &o).unwrap();
        let names: Vec<&str> = s.rules.iter().map(|r| r.agent.as_str()).collect();
        assert_eq!(names, ["claude", "gemini"]);
        let claude = text(home.join(".claude").join("CLAUDE.md")).unwrap();
        assert!(
            claude.starts_with("# my rules\n\n<!-- hyp:start -->"),
            "{claude}"
        );
        assert_eq!(
            text(home.join(".gemini").join("GEMINI.md")).unwrap(),
            AGY_RULES_BLOCK
        );
        assert!(!home.join(".codex").join("AGENTS.md").exists());
        let again = setup_with_env(&env, &o).unwrap();
        assert!(again.rules.iter().all(|r| r.status == STATUS_ALREADY));
        assert!(matches!(&again.to_json(), J::Obj(p) if obj_get(p, "rules").is_some()));
    }

    #[cfg(unix)]
    #[test]
    fn rules_write_through_shared_symlinked_rules_file_once() {
        let tmp = TempDir::new("rules-link");
        let home = &tmp.0;
        let shared = home.join("shared.md");
        fs::write(&shared, "# shared\n").unwrap();
        for dir in [".codex", ".grok"] {
            fs::create_dir_all(home.join(dir)).unwrap();
            std::os::unix::fs::symlink(&shared, home.join(dir).join("AGENTS.md")).unwrap();
        }
        let env = test_env(home);
        let mut o = opts(false, false, &[]);
        o.rules = true;
        let s = setup_with_env(&env, &o).unwrap();
        let md_writes: Vec<_> = s
            .rules
            .iter()
            .filter(|r| r.targets.iter().any(|t| t.ends_with("AGENTS.md")))
            .collect();
        assert_eq!(md_writes.len(), 1, "{:?}", s.rules);
        assert_eq!(md_writes[0].agent, "codex", "{:?}", s.rules);
        let grok_hook = s
            .rules
            .iter()
            .find(|r| r.agent == "grok")
            .expect("grok hook should still wire config.toml when AGENTS.md is symlinked");
        assert!(
            grok_hook.targets.iter().all(|t| t.ends_with("config.toml")),
            "{:?}",
            grok_hook.targets
        );
        let grok_toml = text(home.join(".grok").join("config.toml")).unwrap();
        assert!(grok_toml.contains("[[hooks.PreToolUse]]"), "{grok_toml}");
        let body = text(&shared).unwrap();
        assert_eq!(body.matches(HYP_RULES_START).count(), 1, "{body}");
        for dir in [".codex", ".grok"] {
            let link = home.join(dir).join("AGENTS.md");
            assert!(
                fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        }
    }

    #[test]
    fn sibling_link_created_once() {
        let tmp = TempDir::new("sibling");
        let exe = tmp.0.join(exe_name("hd"));
        fs::write(&exe, b"bin").unwrap();
        let sib = tmp.0.join(exe_name("hyp"));
        assert_eq!(ensure_sibling_link(&exe, true), "would_create");
        assert!(fs::symlink_metadata(&sib).is_err());
        assert_eq!(ensure_sibling_link(&exe, false), "created");
        assert_eq!(fs::read(&sib).unwrap(), b"bin");
        #[cfg(unix)]
        assert_eq!(fs::read_link(&sib).unwrap(), Path::new("hd"));
        assert_eq!(ensure_sibling_link(&exe, false), "exists");
        assert_eq!(ensure_sibling_link(&sib, true), "exists");
        assert_eq!(
            ensure_sibling_link(&tmp.0.join("other"), false),
            "skipped_not_hd_or_hyp"
        );
        let app = tmp.0.join("FastFinder.app/Contents/MacOS");
        fs::create_dir_all(&app).unwrap();
        assert_eq!(
            ensure_sibling_link(&app.join("hyp"), false),
            "skipped_app_bundle"
        );
    }

    #[test]
    fn binary_detection_order() {
        let tmp = TempDir::new("mcpdetect");
        let env = test_env(&tmp.0);
        let dir = tmp.0.join("bin-dir");
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(exe_name("hyp"));
        assert_eq!(
            detect_mcp_bin(&env, Some(&exe), Some("/x/mcp")).as_deref(),
            Some("/x/mcp")
        );
        assert_eq!(detect_mcp_bin(&env, Some(&exe), None), None);
        let sib = dir.join(exe_name("hyperdrive-mcp"));
        fs::write(&sib, "#!/bin/sh\n").unwrap();
        make_exec(&sib);
        assert_eq!(detect_mcp_bin(&env, Some(&exe), Some("")), Some(pstr(&sib)));
        assert_eq!(detect_hyp_bin(&env, Some(&exe)), pstr(&exe));
    }

    #[test]
    fn mcp_unified_writes_short_hd_name_and_env_across_formats_and_toggles_cleanly() {
        let tmp = TempDir::new("unified");
        let home = &tmp.0;
        let mut env = test_env(home);
        env.vars.insert("HYP_GROK_MCP".into(), "1".into());
        fs::write(
            home.join(".claude.json"),
            r#"{"mcpServers": {"other": {"command": "x"}, "hyperdrive": {"command": "/opt/hyperdrive/bin/hyperdrive-mcp", "args": ["--stdio"]}}}"#,
        )
        .unwrap();
        fs::create_dir_all(home.join(".gemini/config")).unwrap();
        fs::write(home.join(".gemini/settings.json"), r#"{"theme": "dark"}"#).unwrap();
        fs::create_dir_all(home.join(".grok")).unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::write(
            home.join(".codex/config.toml"),
            "[mcp_servers.other]\ncommand = \"o\"\n\n[mcp_servers.hyperdrive]\ncommand = \"/opt/hyperdrive/bin/hyperdrive-mcp\"\nargs = [\"--stdio\"]\n",
        )
        .unwrap();
        fs::create_dir_all(home.join(".cursor")).unwrap();
        fs::create_dir_all(home.join(".hermes")).unwrap();
        fs::create_dir_all(home.join(".config/goose")).unwrap();
        fs::create_dir_all(home.join(".config/opencode")).unwrap();
        fs::create_dir_all(home.join(".config/zed")).unwrap();

        let mut u_opts = opts(false, false, &[]);
        u_opts.mcp_unified = true;
        let s = setup_with_env(&env, &u_opts).unwrap();
        assert!(s.mcp_unified);

        let claude = read_json(&home.join(".claude.json"));
        assert_eq!(claude["mcpServers"]["other"]["command"], "x");
        assert!(claude["mcpServers"].get("hyperdrive").is_none());
        assert_eq!(claude["mcpServers"]["hd"]["command"], MCP);
        assert_eq!(claude["mcpServers"]["hd"]["env"]["HYP_MCP_UNIFIED"], "1");
        assert_eq!(claude["mcpServers"]["hd"]["env"]["HYP_MCP_ALLOW_EXEC"], "1");

        let agy = read_json(&home.join(".gemini/config/mcp_config.json"));
        assert_eq!(agy["mcpServers"]["hd"]["env"]["HYP_MCP_UNIFIED"], "1");
        assert_eq!(agy["mcpServers"]["hd"]["env"]["HYP_MCP_ALLOW_EXEC"], "1");
        let gem = read_json(&home.join(".gemini/settings.json"));
        assert_eq!(gem["mcpServers"]["hd"]["env"]["HYP_MCP_UNIFIED"], "1");
        assert_eq!(gem["mcpServers"]["hd"]["env"]["HYP_MCP_ALLOW_EXEC"], "1");
        let cursor = read_json(&home.join(".cursor/mcp.json"));
        assert_eq!(cursor["mcpServers"]["hd"]["env"]["HYP_MCP_UNIFIED"], "1");
        assert_eq!(cursor["mcpServers"]["hd"]["env"]["HYP_MCP_ALLOW_EXEC"], "1");
        let oc = read_json(&home.join(".config/opencode/opencode.json"));
        assert_eq!(oc["mcp"]["hd"]["environment"]["HYP_MCP_UNIFIED"], "1");
        assert_eq!(oc["mcp"]["hd"]["environment"]["HYP_MCP_ALLOW_EXEC"], "1");
        let zed = read_json(&home.join(".config/zed/settings.json"));
        assert_eq!(
            zed["context_servers"]["hd"]["command"]["env"]["HYP_MCP_UNIFIED"],
            "1"
        );
        assert_eq!(
            zed["context_servers"]["hd"]["command"]["env"]["HYP_MCP_ALLOW_EXEC"],
            "1"
        );

        let grok_toml: toml::Value =
            toml::from_str(&text(home.join(".grok/config.toml")).unwrap()).unwrap();
        assert_eq!(
            grok_toml["mcp_servers"]["hd"]["command"].as_str(),
            Some(MCP)
        );
        assert_eq!(
            grok_toml["mcp_servers"]["hd"]["env"]["HYP_MCP_UNIFIED"].as_str(),
            Some("1")
        );
        assert_eq!(
            grok_toml["mcp_servers"]["hd"]["env"]["HYP_MCP_ALLOW_EXEC"].as_str(),
            Some("1")
        );
        let codex_toml: toml::Value =
            toml::from_str(&text(home.join(".codex/config.toml")).unwrap()).unwrap();
        assert_eq!(
            codex_toml["mcp_servers"]["other"]["command"].as_str(),
            Some("o")
        );
        assert!(codex_toml["mcp_servers"].get("hyperdrive").is_none());
        assert_eq!(
            codex_toml["mcp_servers"]["hd"]["env"]["HYP_MCP_UNIFIED"].as_str(),
            Some("1")
        );
        assert_eq!(
            codex_toml["mcp_servers"]["hd"]["env"]["HYP_MCP_ALLOW_EXEC"].as_str(),
            Some("1")
        );

        let hermes_yaml: serde_yaml::Value =
            serde_yaml::from_str(&text(home.join(".hermes/config.yaml")).unwrap()).unwrap();
        assert_eq!(
            hermes_yaml["mcp_servers"]["hd"]["env"]["HYP_MCP_UNIFIED"],
            "1"
        );
        assert_eq!(
            hermes_yaml["mcp_servers"]["hd"]["env"]["HYP_MCP_ALLOW_EXEC"],
            "1"
        );
        let goose_yaml: serde_yaml::Value =
            serde_yaml::from_str(&text(home.join(".config/goose/config.yaml")).unwrap()).unwrap();
        assert_eq!(
            goose_yaml["extensions"]["hd"]["envs"]["HYP_MCP_UNIFIED"],
            "1"
        );
        assert_eq!(
            goose_yaml["extensions"]["hd"]["envs"]["HYP_MCP_ALLOW_EXEC"],
            "1"
        );

        // Second unified run is strictly idempotent.
        let snap1 = snapshot(home);
        let s2 = setup_with_env(&env, &u_opts).unwrap();
        assert!(
            s2.results
                .iter()
                .all(|r| r.status == STATUS_ALREADY || r.status == STATUS_SKIPPED),
            "{:?}",
            s2.results
        );
        assert_eq!(snapshot(home), snap1);

        // `--mcp-unified --no-exec` keeps HYP_MCP_UNIFIED=1 and omits HYP_MCP_ALLOW_EXEC.
        let mut no_exec_opts = u_opts.clone();
        no_exec_opts.no_exec = true;
        let _ = setup_with_env(&env, &no_exec_opts).unwrap();
        let claude_ne = read_json(&home.join(".claude.json"));
        assert_eq!(claude_ne["mcpServers"]["hd"]["env"]["HYP_MCP_UNIFIED"], "1");
        assert!(
            claude_ne["mcpServers"]["hd"]["env"]
                .get("HYP_MCP_ALLOW_EXEC")
                .is_none()
        );
        let codex_ne: toml::Value =
            toml::from_str(&text(home.join(".codex/config.toml")).unwrap()).unwrap();
        assert_eq!(
            codex_ne["mcp_servers"]["hd"]["env"]["HYP_MCP_UNIFIED"].as_str(),
            Some("1")
        );
        assert!(
            codex_ne["mcp_servers"]["hd"]["env"]
                .get("HYP_MCP_ALLOW_EXEC")
                .is_none()
        );
        let hermes_ne: serde_yaml::Value =
            serde_yaml::from_str(&text(home.join(".hermes/config.yaml")).unwrap()).unwrap();
        assert_eq!(
            hermes_ne["mcp_servers"]["hd"]["env"]["HYP_MCP_UNIFIED"],
            "1"
        );
        assert!(
            hermes_ne["mcp_servers"]["hd"]["env"]
                .get("HYP_MCP_ALLOW_EXEC")
                .is_none()
        );

        // Toggling back to standard 7-tool mode removes synthetic `hd` and restores `hyperdrive`.
        let _ = setup_with_env(&env, &opts(false, false, &[])).unwrap();
        let claude_back = read_json(&home.join(".claude.json"));
        assert!(claude_back["mcpServers"].get("hd").is_none());
        assert_eq!(claude_back["mcpServers"]["hyperdrive"]["command"], MCP);
        let codex_back: toml::Value =
            toml::from_str(&text(home.join(".codex/config.toml")).unwrap()).unwrap();
        assert!(codex_back["mcp_servers"].get("hd").is_none());
        assert_eq!(
            codex_back["mcp_servers"]["hyperdrive"]["command"].as_str(),
            Some(MCP)
        );
    }

    #[test]
    fn slim_tools_configures_claude_settings_json_idempotently() {
        let tmp = TempDir::new("slim");
        let home = &tmp.0;
        let env = test_env(home);
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::write(
            home.join(".claude/settings.json"),
            r#"{"model": "opus", "env": {"EMBEDDED_SEARCH_TOOLS": "false"}, "permissions": {"allow": ["Read"], "deny": ["WebFetch"]}}"#,
        )
        .unwrap();

        let mut s_opts = opts(false, false, &["claude"]);
        s_opts.mcp_unified = true;
        s_opts.slim_tools = true;
        let res = setup_with_env(&env, &s_opts).unwrap();
        assert_eq!(result(&res, "claude").status, STATUS_UPDATED);
        let st = read_json(&home.join(".claude/settings.json"));
        assert_eq!(st["model"], "opus");
        assert_eq!(st["env"]["EMBEDDED_SEARCH_TOOLS"], "false");
        assert_eq!(st["env"]["ENABLE_TOOL_SEARCH"], "false");
        assert_eq!(
            st["permissions"]["allow"],
            serde_json::json!(["Read", "mcp__hd__hd"])
        );
        assert_eq!(
            st["permissions"]["deny"],
            serde_json::json!([
                "WebFetch",
                "Grep",
                "Glob",
                "NotebookEdit",
                "WebSearch",
                "CronCreate",
                "CronDelete",
                "CronList",
                "RemoteTrigger",
                "PushNotification",
                "DesignSync",
                "ScheduleWakeup",
                "Workflow"
            ])
        );

        let before = snapshot(home);
        let res2 = setup_with_env(&env, &s_opts).unwrap();
        assert_eq!(result(&res2, "claude").status, STATUS_ALREADY);
        assert_eq!(snapshot(home), before);

        // Without --slim-tools, `--mcp-unified` leaves Claude settings.json untouched.
        let tmp_plain = TempDir::new("no-slim");
        let env_plain = test_env(&tmp_plain.0);
        let mut p_opts = opts(false, false, &["claude"]);
        p_opts.mcp_unified = true;
        setup_with_env(&env_plain, &p_opts).unwrap();
        assert!(!tmp_plain.0.join(".claude/settings.json").exists());
    }

    #[test]
    fn setup_then_revert_round_trip_across_all_27_agents_rules_hooks_shims_and_links() {
        let tmp = TempDir::new("revert-27");
        let home = &tmp.0;
        let env = test_env(home);

        // Seed user settings across JSON, TOML, YAML, rules, and Claude settings.json to verify
        // key order and user entries survive setup -> revert unchanged.
        fs::write(
            home.join(".claude.json"),
            r#"{"zeta": 1, "mcpServers": {"other": {"command": "x", "args": []}}, "alpha": true}"#,
        )
        .unwrap();
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::write(
            home.join(".claude/settings.json"),
            "{\n  \"model\": \"opus\",\n  \"env\": {\n    \"EMBEDDED_SEARCH_TOOLS\": \"false\"\n  },\n  \"permissions\": {\n    \"allow\": [\n      \"Read\"\n    ],\n    \"deny\": [\n      \"WebFetch\"\n    ]\n  },\n  \"hooks\": {\n    \"UserPromptSubmit\": [\n      {\n        \"hooks\": [\n          {\n            \"type\": \"command\",\n            \"command\": \"echo keep-me\",\n            \"timeout\": 5\n          }\n        ]\n      }\n    ]\n  }\n}\n",
        )
        .unwrap();
        let claude_settings_before = text(home.join(".claude/settings.json")).unwrap();
        fs::write(
            home.join(".claude/CLAUDE.md"),
            "# My Claude Rules\nKeep this.\n",
        )
        .unwrap();
        fs::create_dir_all(home.join(".grok")).unwrap();
        fs::write(home.join(".grok/AGENTS.md"), "# Grok User Rules\n").unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::write(
            home.join(".codex/config.toml"),
            "model = \"o3\"\n\n[mcp_servers.other]\ncommand = \"o\"\n",
        )
        .unwrap();
        fs::create_dir_all(home.join(".hermes")).unwrap();
        fs::write(
            home.join(".hermes/config.yaml"),
            "model: h\nmcp_servers:\n  github:\n    command: gh\nother: 1\n",
        )
        .unwrap();

        let mut s_opts = opts(true, false, &[]);
        s_opts.mcp_unified = true;
        s_opts.slim_tools = true;
        s_opts.rules = true;
        let s1 = setup_with_env(&env, &s_opts).unwrap();
        assert_eq!(s1.configured_count(), 27);
        assert!(
            home.join(".omp/agent/extensions/hyperdrive-omp.ts")
                .is_file()
        );
        assert!(home.join(".pi/agent/extensions/hyperdrive-pi.ts").is_file());

        // Dry-run revert reports 27 `reverted` without modifying disk.
        let before_dry = snapshot(home);
        let r_dry = revert_with_env(
            &env,
            &RevertOpts {
                all: true,
                agents: Vec::new(),
                dry_run: true,
                json: false,
            },
        )
        .unwrap();
        assert_eq!(r_dry.reverted_count(), 27);
        assert_eq!(snapshot(home), before_dry);

        // Real revert cleans all 27 agents, rules, Claude hooks/permissions, and Pi/OMP shims.
        let r1 = revert_with_env(
            &env,
            &RevertOpts {
                all: true,
                agents: Vec::new(),
                dry_run: false,
                json: false,
            },
        )
        .unwrap();
        assert_eq!(r1.results.len(), 27);
        assert_eq!(r1.reverted_count(), 27, "{:?}", r1.results);
        assert!(
            !home
                .join(".omp/agent/extensions/hyperdrive-omp.ts")
                .exists()
        );
        assert!(!home.join(".pi/agent/extensions/hyperdrive-pi.ts").exists());
        assert!(!home.join(".continue/mcpServers/hyperdrive.json").exists());

        // Verify JSON key order (`zeta`, `mcpServers`, `alpha`) and user `other` server preserved.
        let claude_after = text(home.join(".claude.json")).unwrap();
        let pos_z = claude_after.find("\"zeta\"").unwrap();
        let pos_m = claude_after.find("\"mcpServers\"").unwrap();
        let pos_a = claude_after.find("\"alpha\"").unwrap();
        assert!(pos_z < pos_m && pos_m < pos_a, "{claude_after}");
        let claude_j = read_json(&home.join(".claude.json"));
        assert!(claude_j["mcpServers"].get("hd").is_none());
        assert!(claude_j["mcpServers"].get("hyperdrive").is_none());
        assert_eq!(claude_j["mcpServers"]["other"]["command"], "x");

        // Verify Claude settings.json restored byte-for-byte (`model`, `EMBEDDED_SEARCH_TOOLS`, `WebFetch`, user hook).
        assert_eq!(
            text(home.join(".claude/settings.json")).unwrap(),
            claude_settings_before
        );
        assert_eq!(
            text(home.join(".claude/CLAUDE.md")).unwrap(),
            "# My Claude Rules\nKeep this.\n"
        );
        assert_eq!(
            text(home.join(".grok/AGENTS.md")).unwrap(),
            "# Grok User Rules\n"
        );
        assert_eq!(
            text(home.join(".codex/config.toml")).unwrap(),
            "model = \"o3\"\n\n[mcp_servers.other]\ncommand = \"o\"\n"
        );
        assert_eq!(
            text(home.join(".hermes/config.yaml")).unwrap(),
            "model: h\nmcp_servers:\n  github:\n    command: gh\nother: 1\n"
        );

        // Second revert is strictly idempotent (`already_clean` across all 27).
        let after_first = snapshot(home);
        let r2 = revert_with_env(
            &env,
            &RevertOpts {
                all: true,
                agents: Vec::new(),
                dry_run: false,
                json: false,
            },
        )
        .unwrap();
        assert_eq!(r2.reverted_count(), 0);
        assert_eq!(r2.clean_count(), 27);
        assert_eq!(snapshot(home), after_first);
    }

    #[test]
    fn cli_links_create_hd_hgrep_hfind_protect_regular_files_and_revert_cleanly() {
        let tmp = TempDir::new("cli-links");
        let env = test_env(&tmp.0);
        let bin_dir = tmp.0.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let hyp_exe = bin_dir.join(exe_name("hyp"));
        fs::write(&hyp_exe, b"hyp-binary").unwrap();
        make_exec(&hyp_exe);

        // Pre-seed a user-owned regular file at `hfind` to verify setup NEVER overwrites it
        // and revert NEVER deletes it.
        let user_hfind = bin_dir.join(exe_name("hfind"));
        fs::write(&user_hfind, b"user-custom-tool").unwrap();

        let (sib, links) = ensure_cli_links(&env, Some(&hyp_exe), false);
        assert_eq!(sib, "created");
        assert!(bin_dir.join(exe_name("hd")).exists());
        assert!(bin_dir.join(exe_name("hgrep")).exists());
        assert_eq!(fs::read(&user_hfind).unwrap(), b"user-custom-tool");
        assert!(
            links
                .iter()
                .any(|(n, st)| n.starts_with("hfind") && st == "skipped_existing_file"),
            "{links:?}"
        );

        let removed = remove_cli_links(&env, Some(&hyp_exe), false);
        assert_eq!(
            removed,
            vec![
                pstr(&bin_dir.join(exe_name("hd"))),
                pstr(&bin_dir.join(exe_name("hgrep"))),
            ]
        );
        assert!(!bin_dir.join(exe_name("hd")).exists());
        assert!(!bin_dir.join(exe_name("hgrep")).exists());
        assert_eq!(fs::read(&user_hfind).unwrap(), b"user-custom-tool");
        assert!(bin_dir.join(exe_name("hyp")).exists());

        // App-bundle exe falls back to `~/.local/bin` without writing inside `.app`.
        let app_dir = tmp.0.join("FastFinder.app/Contents/MacOS");
        fs::create_dir_all(&app_dir).unwrap();
        let app_hyp = app_dir.join(exe_name("hyp"));
        fs::write(&app_hyp, b"app-hyp").unwrap();
        make_exec(&app_hyp);
        let (_app_sib, app_links) = ensure_cli_links(&env, Some(&app_hyp), false);
        assert!(!app_dir.join(exe_name("hgrep")).exists());
        assert!(
            tmp.0.join(".local/bin").join(exe_name("hd")).exists(),
            "{app_links:?}"
        );
        assert!(
            tmp.0.join(".local/bin").join(exe_name("hgrep")).exists(),
            "{app_links:?}"
        );
        let removed_app = remove_cli_links(&env, Some(&app_hyp), false);
        assert_eq!(removed_app.len(), 3, "{removed_app:?}");
        assert!(!tmp.0.join(".local/bin").join(exe_name("hd")).exists());
        assert!(!tmp.0.join(".local/bin").join(exe_name("hgrep")).exists());
        assert!(!tmp.0.join(".local/bin").join(exe_name("hfind")).exists());
    }

    #[test]
    fn grok_setup_is_cli_first_prunes_stale_mcp_and_reverts_cleanly() {
        let tmp = TempDir::new("grok-cli-first");
        let home = &tmp.0;
        let env = test_env(home);
        fs::create_dir_all(home.join(".grok")).unwrap();
        fs::write(
            home.join(".grok/config.toml"),
            "model = \"grok-4.7\"\n\n[mcp_servers.hyperdrive]\ncommand = \"/old/mcp\"\nargs = [\"--stdio\"]\n",
        )
        .unwrap();

        let s1 = setup_with_env(&env, &opts(false, false, &["grok"])).unwrap();
        assert_eq!(result(&s1, "grok").status, STATUS_UPDATED);
        let toml_after = text(home.join(".grok/config.toml")).unwrap();
        assert!(toml_after.contains("model = \"grok-4.7\""), "{toml_after}");
        assert!(
            !toml_after.contains("mcp_servers.hyperdrive"),
            "stale MCP block must be pruned: {toml_after}"
        );
        let md = text(home.join(".grok/AGENTS.md")).unwrap();
        assert_eq!(md, GROK_RULES_BLOCK);

        // Second run is strictly idempotent.
        let s2 = setup_with_env(&env, &opts(false, false, &["grok"])).unwrap();
        assert_eq!(result(&s2, "grok").status, STATUS_ALREADY);

        // Revert removes managed block cleanly while keeping user TOML settings.
        let r1 = revert_with_env(
            &env,
            &RevertOpts {
                all: false,
                agents: vec!["grok".into()],
                dry_run: false,
                json: false,
            },
        )
        .unwrap();
        assert_eq!(r1.reverted_count(), 1);
        assert_eq!(text(home.join(".grok/AGENTS.md")).unwrap(), "");
        assert_eq!(text(home.join(".grok/config.toml")).unwrap(), toml_after);
    }

    #[test]
    fn setup_then_revert_in_empty_home_leaves_zero_setup_cli_links() {
        let tmp = TempDir::new("empty-links-150");
        let env = test_env(&tmp.0);
        let bin_dir = tmp.0.join(".local/bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let hyp_exe = bin_dir.join(exe_name("hyp"));
        fs::write(&hyp_exe, b"real-hyp-binary").unwrap();
        make_exec(&hyp_exe);

        let (sib, _) = ensure_cli_links(&env, Some(&hyp_exe), false);
        assert_eq!(sib, "created");
        for stem in ["hd", "hgrep", "hfind"] {
            assert!(bin_dir.join(exe_name(stem)).exists(), "missing {stem}");
        }

        let removed = remove_cli_links(&env, Some(&hyp_exe), false);
        assert_eq!(removed.len(), 3, "{removed:?}");
        for stem in ["hd", "hgrep", "hfind"] {
            assert!(
                fs::symlink_metadata(bin_dir.join(exe_name(stem))).is_err(),
                "leftover link {stem}"
            );
        }
        assert_eq!(fs::read(&hyp_exe).unwrap(), b"real-hyp-binary");
    }

    #[test]
    fn grok_rules_wires_pretooluse_hook_idempotently_preserves_user_hooks_and_reverts_cleanly() {
        let tmp = TempDir::new("grok-hook-153");
        let home = &tmp.0;
        let env = test_env(home);
        fs::create_dir_all(home.join(".grok")).unwrap();
        let initial_toml = "\
[models]
default = \"grok-4.7\"

[[hooks.PreToolUse]]
matcher = \"Bash\"
[[hooks.PreToolUse.hooks]]
type = \"command\"
command = \"/opt/user/guard.sh\"
timeout = 5

[mcp_servers.hyperdrive]
command = \"/old/mcp\"
args = [\"--stdio\"]
";
        fs::write(home.join(".grok/config.toml"), initial_toml).unwrap();

        let mut s_opts = opts(false, false, &["grok"]);
        s_opts.rules = true;
        let s1 = setup_with_env(&env, &s_opts).unwrap();
        assert_eq!(result(&s1, "grok").status, STATUS_UPDATED);
        assert_eq!(s1.rules.len(), 1);
        assert_eq!(s1.rules[0].status, STATUS_UPDATED);

        let after_toml = text(home.join(".grok/config.toml")).unwrap();
        assert!(
            !after_toml.contains("mcp_servers.hyperdrive"),
            "{after_toml}"
        );
        let doc: toml::Value = toml::from_str(&after_toml).unwrap();
        assert_eq!(doc["models"]["default"].as_str(), Some("grok-4.7"));
        let hooks = doc["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(hooks.len(), 2, "{after_toml}");
        assert_eq!(hooks[0]["matcher"].as_str(), Some("Bash"));
        assert_eq!(hooks[1]["matcher"].as_str(), Some("Grep|Glob|grep|glob"));
        assert!(
            hooks[1]["hooks"][0]["command"]
                .as_str()
                .unwrap()
                .contains("--claude-hook")
        );
        let post_hooks = doc["hooks"]["PostToolUse"].as_array().unwrap();
        assert_eq!(post_hooks.len(), 1, "{after_toml}");
        assert_eq!(
            post_hooks[0]["matcher"].as_str(),
            Some(
                "run_terminal_command|Bash|bash|TaskOutput|get_command_or_subagent_output|ListDir|list_dir|Read|read_file"
            )
        );
        assert_eq!(post_hooks[0]["hooks"][0]["timeout"].as_integer(), Some(5));
        assert!(
            post_hooks[0]["hooks"][0]["command"]
                .as_str()
                .unwrap()
                .contains("--claude-hook")
        );

        // Idempotent second run writes zero bytes.
        let snap1 = snapshot(home);
        let s2 = setup_with_env(&env, &s_opts).unwrap();
        assert_eq!(result(&s2, "grok").status, STATUS_ALREADY);
        assert_eq!(s2.rules[0].status, STATUS_ALREADY);
        assert_eq!(snapshot(home), snap1);

        // Revert strips Hyperdrive's hooks & rules while preserving user `[models]` and `Bash` hook.
        let r1 = revert_with_env(
            &env,
            &RevertOpts {
                all: false,
                agents: vec!["grok".into()],
                dry_run: false,
                json: false,
            },
        )
        .unwrap();
        assert_eq!(r1.reverted_count(), 1);
        let rev_toml = text(home.join(".grok/config.toml")).unwrap();
        let rev_doc: toml::Value = toml::from_str(&rev_toml).unwrap();
        assert_eq!(rev_doc["models"]["default"].as_str(), Some("grok-4.7"));
        let rev_hooks = rev_doc["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(rev_hooks.len(), 1, "{rev_toml}");
        assert_eq!(rev_hooks[0]["matcher"].as_str(), Some("Bash"));
        assert!(rev_doc["hooks"].get("PostToolUse").is_none(), "{rev_toml}");
        assert!(!rev_toml.contains("--claude-hook"), "{rev_toml}");
    }

    #[test]
    fn parse_revert_and_setup_revert_flags() {
        let s = parse_setup_args(&argv(&["--revert", "--all", "--dry-run", "--json"]))
            .unwrap()
            .unwrap();
        assert!(s.revert && s.all && s.dry_run && s.json);
        let s2 = parse_setup_args(&argv(&["--uninstall", "--agent=oh-my-pi"]))
            .unwrap()
            .unwrap();
        assert!(s2.revert && s2.agents == vec!["oh-my-pi".to_owned()]);
        assert!(parse_setup_args(&argv(&["--revert", "--print-rules"])).is_err());

        assert_eq!(parse_revert_args(&argv(&["-h"])).unwrap(), None);
        let r = parse_revert_args(&argv(&[
            "--all",
            "--agent",
            "Claude",
            "--dry-run",
            "--json",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(
            r,
            RevertOpts {
                all: true,
                agents: vec!["claude".into()],
                dry_run: true,
                json: true,
            }
        );
        assert!(parse_revert_args(&argv(&["--agent", "nope"])).is_err());
        assert!(parse_revert_args(&argv(&["--bogus"])).is_err());
    }

    #[test]
    fn claude_rules_block_is_minimal_skips_greenfield_and_prunes_legacy_user_prompt_hook() {
        assert!(
            CLAUDE_RULES_BLOCK.len() <= 240,
            "CLAUDE_RULES_BLOCK too long: {}B\n{CLAUDE_RULES_BLOCK}",
            CLAUDE_RULES_BLOCK.len()
        );
        assert!(CLAUDE_RULES_BLOCK.contains(">=10 files"));
        assert!(CLAUDE_RULES_BLOCK.contains("greenfield"));
        assert!(CLAUDE_RULES_BLOCK.contains("known paths"));
        assert!(CLAUDE_RULES_BLOCK.contains("limit<=180"));
        assert!(!CLAUDE_RULES_BLOCK.contains("MUST run hyp FIRST"));

        let tmp = TempDir::new("w41-prune-ups");
        let home = &tmp.0;
        let env = test_env(home);
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::write(
            home.join(".claude/settings.json"),
            "{\n  \"hooks\": {\n    \"UserPromptSubmit\": [\n      {\n        \"hooks\": [\n          {\n            \"type\": \"command\",\n            \"command\": \"echo keep-user\",\n            \"timeout\": 5\n          }\n        ]\n      },\n      {\n        \"hooks\": [\n          {\n            \"type\": \"command\",\n            \"command\": \"printf '%s\\\\n' \\\"Use hyp for search legacy\\\"\",\n            \"timeout\": 5\n          }\n        ]\n      }\n    ]\n  }\n}\n",
        )
        .unwrap();

        let mut s_opts = opts(false, false, &["claude"]);
        s_opts.rules = true;
        let s1 = setup_with_env(&env, &s_opts).unwrap();
        assert_eq!(s1.rules[0].status, STATUS_UPDATED);

        let st = read_json(&home.join(".claude/settings.json"));
        let ups = st["hooks"]["UserPromptSubmit"].as_array().unwrap();
        assert_eq!(ups.len(), 1, "legacy hook must be pruned: {st}");
        assert_eq!(ups[0]["hooks"][0]["command"], "echo keep-user");
        let pre = st["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 1, "PreToolUse hook must remain installed: {st}");
        assert_eq!(pre[0]["matcher"], "Grep|Glob");
        let post = st["hooks"]["PostToolUse"].as_array().unwrap();
        assert_eq!(post.len(), 1, "PostToolUse hook must be installed: {st}");
        assert_eq!(post[0]["matcher"], "Bash|TaskOutput|Read");

        // Second run is strictly idempotent.
        let s2 = setup_with_env(&env, &s_opts).unwrap();
        assert_eq!(s2.rules[0].status, STATUS_ALREADY);

        struct BrokenPipeWriter;
        impl Write for BrokenPipeWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
            }
        }
        let mut bp = BrokenPipeWriter;
        assert!(!write_writer_checked(&mut bp, "hello\n").unwrap());
    }
}
