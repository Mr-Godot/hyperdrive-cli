mod client;
mod format;
mod grep;
mod setup;
mod tier0;

use serde_json::{Value, json};
use std::env;
use std::fs;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Component, Path, PathBuf};

const DEFAULT_LIMIT: u64 = 50;
const MAX_LIMIT: u64 = 2_000;
const DEFAULT_AGENT_ARTIFACTS: [&str; 4] = ["target", "dist", ".venv", "__pycache__"];

fn invoked_prog_name() -> &'static str {
    let raw = env::args().next().unwrap_or_default();
    let stem = Path::new(&raw)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("hd");
    if stem.eq_ignore_ascii_case("hyp") {
        "hyp"
    } else {
        "hd"
    }
}

pub fn main_entry() {
    let prog = invoked_prog_name();
    match run(prog) {
        Ok(0) => {}
        Ok(code) => std::process::exit(code),
        Err((code, err)) => {
            eprintln!("{prog}: {err}");
            std::process::exit(code);
        }
    }
}

#[derive(Debug, Default)]
struct SearchOpts {
    positionals: Vec<String>,
    scope: Option<PathBuf>,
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
    include_artifacts: bool,
    no_wait: bool,
}

enum CommandMode {
    Help,
    Version,
    Doctor,
    GrepHelp,
    SetupHelp,
    Setup(setup::SetupOpts),
    Grep(grep::GrepOpts),
    Find(SearchOpts),
    Sizes {
        paths: Vec<PathBuf>,
        json: bool,
        agent: bool,
        /// `-b` / `--bytes`: exact integer byte counts (`du -sb`).
        bytes: bool,
        no_wait: bool,
    },
    Recent(SearchOpts),
    Info {
        json: bool,
        agent: bool,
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
}

const HELP: &str = "\
{PROG} {VERSION} - instant file search (talks to hyperdrive-helper)

USAGE:
  {PROG} [FLAGS] <WORDS...> [DIR]    search names (all words must match)
  {PROG} g [FLAGS] <PATTERN> [PATH]  search file contents (= {PROG} grep; '{PROG} g -h')
  {PROG} recent [--since 5m] [DIR]   files changed or deleted recently
  {PROG} sizes [-b|-h] [DIR...]      folder size, file and folder counts (-b: exact bytes)
  {PROG} status                      index root, coverage, entries
  {PROG} doctor                      diagnose socket/pipe and helper setup
  {PROG} setup [--all|--agent SLUG]   register hyp + hyperdrive-mcp with 27 AI coding agents
  {PROG} root [list|add DIR|rm DIR|content]  manage indexed roots and Tier 2 trigram index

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
      --include-artifacts  keep build folders in --agent mode
      --no-wait            do not wait for the first index build
  -h, --help               this help
  -V, --version            version

ENVIRONMENT:
  HYPERDRIVE_SOCK          helper socket (Unix) or \\\\.\\pipe\\... (Windows)
  HYPERDRIVE_HELPER        helper binary used for auto-start";

fn print_help(prog: &str) {
    println!(
        "{}",
        HELP.replace("{PROG}", prog)
            .replace("{VERSION}", env!("CARGO_PKG_VERSION"))
    );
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

fn canonical_dir(raw: &str) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    let resolved = client::strip_verbatim_prefix(
        fs::canonicalize(path)
            .map_err(|e| format!("cannot resolve path '{}': {e}", path.display()))?,
    );
    if !resolved.is_dir() {
        return Err(format!("'{}' is not a directory", resolved.display()));
    }
    Ok(resolved)
}

fn parse_args(args: &[String]) -> Result<CommandMode, String> {
    if args.is_empty() {
        return Ok(CommandMode::Help);
    }
    match args[0].as_str() {
        "-h" | "--help" | "help" => return Ok(CommandMode::Help),
        "-V" | "--version" | "version" => return Ok(CommandMode::Version),
        "doctor" => return Ok(CommandMode::Doctor),
        "setup" => {
            return Ok(match setup::parse_setup_args(&args[1..])? {
                None => CommandMode::SetupHelp,
                Some(opts) => CommandMode::Setup(opts),
            });
        }
        "grep" | "g" => {
            return Ok(match grep::parse_grep_args(&args[1..])? {
                None => CommandMode::GrepHelp,
                Some(opts) => CommandMode::Grep(opts),
            });
        }
        "info" | "status" => {
            let mut json = false;
            let mut agent = false;
            for a in &args[1..] {
                match a.as_str() {
                    "-j" | "--json" => json = true,
                    "-a" | "--agent" => agent = true,
                    "-h" | "--help" => return Ok(CommandMode::Help),
                    other => return Err(format!("unknown flag for info: {other}")),
                }
            }
            return Ok(CommandMode::Info { json, agent });
        }
        "roots" => {
            let json = args[1..]
                .iter()
                .any(|a| matches!(a.as_str(), "-j" | "--json" | "-a" | "--agent"));
            return Ok(CommandMode::RootList { json });
        }
        "root" => return parse_root_subcommand(&args[1..]),
        "sizes" => return parse_sizes_subcommand(&args[1..]),
        "du" => return parse_sizes_subcommand(&args[1..]),
        "recent" => {
            return Ok(match parse_search_opts(&args[1..], true)? {
                None => CommandMode::Help,
                Some(opts) => CommandMode::Recent(opts),
            });
        }
        _ => {}
    }

    // `hyp -b sizes DIR`, `hyp -a sizes`: sizes flags may come before the subcommand.
    if let Some(k) = args.iter().position(|a| a == "sizes")
        && k > 0
        && args[..k].iter().all(|a| is_sizes_flag(a))
    {
        let mut rest: Vec<String> = args[..k].to_vec();
        rest.extend_from_slice(&args[k + 1..]);
        return parse_sizes_subcommand(&rest);
    }

    let ddash = args.iter().position(|a| a == "--").unwrap_or(args.len());
    if let Some(pos) = args[..ddash].iter().position(|a| a == "--grep") {
        let mut rest = args.to_vec();
        rest.remove(pos);
        return Ok(match grep::parse_grep_args(&rest)? {
            None => CommandMode::GrepHelp,
            Some(opts) => CommandMode::Grep(opts),
        });
    }
    if let Some(pos) = args[..ddash].iter().position(|a| a == "--recent") {
        let mut rest = args.to_vec();
        rest.remove(pos);
        return Ok(match parse_search_opts(&rest, true)? {
            None => CommandMode::Help,
            Some(opts) => CommandMode::Recent(opts),
        });
    }

    match parse_search_opts(args, false)? {
        None => Ok(CommandMode::Help),
        Some(opts) => Ok(CommandMode::Find(opts)),
    }
}

fn parse_root_subcommand(args: &[String]) -> Result<CommandMode, String> {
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
            let path = canonical_dir(raw)?;
            Ok(CommandMode::RootAdd { path, json })
        }
        "remove" | "rm" => {
            let Some(&raw) = pos.get(1) else {
                return Err("expected 'root remove <PATH>'".into());
            };
            // A root whose drive is gone cannot be canonicalized: the helper still has it in
            // its list, so send the absolute path as typed and let the helper match it.
            let path = fs::canonicalize(raw)
                .map(client::strip_verbatim_prefix)
                .or_else(|_| std::path::absolute(raw))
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
            let root = pos.get(2).map(|raw| canonical_dir(raw)).transpose()?;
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
const SIZES_LONG_FLAGS: [&str; 10] = [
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
];

/// Short `sizes` flags; they may be clustered (`-sb`, `-shL`).
const SIZES_SHORT_FLAGS: &str = "bhsLja";

fn is_sizes_flag(arg: &str) -> bool {
    SIZES_LONG_FLAGS.contains(&arg)
        || arg.strip_prefix('-').is_some_and(|c| {
            !c.is_empty()
                && !c.starts_with('-')
                && c.chars().all(|ch| SIZES_SHORT_FLAGS.contains(ch))
        })
}

fn parse_sizes_subcommand(args: &[String]) -> Result<CommandMode, String> {
    let mut json = false;
    let mut agent = false;
    let mut bytes = false;
    let mut no_wait = false;
    let mut raw_paths = Vec::new();
    let mut after_ddash = false;
    for a in args {
        if after_ddash {
            raw_paths.push(a.as_str());
            continue;
        }
        match a.as_str() {
            "--" => after_ddash = true,
            "--help" => return Ok(CommandMode::Help),
            "-j" | "--json" => json = true,
            "-a" | "--agent" => agent = true,
            "-b" | "--bytes" => bytes = true,
            "-h" | "--human-readable" | "--si" => bytes = false,
            "-s" | "--summarize" | "-L" | "--dereference" | "--apparent-size" | "-c"
            | "--total" => {}
            "--no-wait" => no_wait = true,
            s if s.starts_with('-') && s.len() > 1 && is_sizes_flag(s) => {
                for ch in s[1..].chars() {
                    match ch {
                        'b' => bytes = true,
                        'h' => bytes = false,
                        'j' => json = true,
                        'a' => agent = true,
                        _ => {}
                    }
                }
            }
            s if s.starts_with('-') && s.len() > 1 => {
                return Err(format!(
                    "unknown sizes flag: {s} (sizes takes -b/--bytes, -h, -s, -L, -j, -a, --no-wait)"
                ));
            }
            s => raw_paths.push(s),
        }
    }
    let mut paths = Vec::new();
    if raw_paths.is_empty() {
        paths.push(canonical_dir(".")?);
    } else {
        for raw in raw_paths {
            paths.push(canonical_dir(raw)?);
        }
    }
    Ok(CommandMode::Sizes {
        paths,
        json,
        agent,
        bytes,
        no_wait,
    })
}

fn parse_search_opts(args: &[String], is_recent: bool) -> Result<Option<SearchOpts>, String> {
    let mut opts = SearchOpts::default();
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
            "-g" | "--glob" => opts.globs.push(next_val(&mut i, arg)?),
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
            "-H" | "--hidden" => opts.hidden = true,
            "-c" | "--cwd" => opts.use_cwd = true,
            "-d" | "--dir" | "--scope" | "--search-path" => {
                let val = next_val(&mut i, arg)?;
                opts.scope = Some(canonical_dir(&val)?);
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

    if opts.scope.is_none() && opts.use_cwd {
        opts.scope = Some(canonical_dir(".")?);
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

    // Resolve trailing `[SCOPE]` positional if `--scope` / `--cwd` was not already provided.
    if opts.scope.is_none() && !opts.positionals.is_empty() {
        let last_is_dir = Path::new(opts.positionals.last().unwrap()).is_dir();
        if last_is_dir
            && (opts.positionals.len() >= 2
                || (opts.positionals.len() == 1 && (is_recent || has_named_filter)))
        {
            let last = opts.positionals.pop().unwrap();
            opts.scope = Some(canonical_dir(&last)?);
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
    if !opts.globs.is_empty() {
        req["globs"] = opts.globs.clone().into();
    }
    if !opts.not_globs.is_empty() {
        req["not_globs"] = opts.not_globs.clone().into();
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

fn is_grep_invocation(args: &[String]) -> bool {
    if matches!(args.first().map(String::as_str), Some("grep" | "g")) {
        return true;
    }
    let ddash = args.iter().position(|a| a == "--").unwrap_or(args.len());
    args[..ddash].iter().any(|a| a == "--grep")
}

/// Exit code of a command line that does not parse: 2 for usage and flag errors, as in grep
/// and du; 1 when a named path does not exist or is not a folder.
fn parse_error_code(raw_args: &[String], err: &str) -> i32 {
    if is_grep_invocation(raw_args) {
        return 2;
    }
    if err.starts_with("cannot resolve path") || err.contains("is not a directory") {
        1
    } else {
        2
    }
}

fn run(prog: &str) -> Result<i32, (i32, String)> {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let mode = parse_args(&raw_args).map_err(|e| (parse_error_code(&raw_args, &e), e))?;
    let err_code = if is_grep_invocation(&raw_args) { 2 } else { 1 };
    run_mode(prog, mode).map_err(|e| (err_code, e))
}

fn run_mode(prog: &str, mode: CommandMode) -> Result<i32, String> {
    match mode {
        CommandMode::Help => {
            print_help(prog);
            return Ok(0);
        }
        CommandMode::Version => {
            println!("{prog} {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        CommandMode::Doctor => {
            let (report, healthy) = client::doctor_report(prog);
            println!("{report}");
            return Ok(if healthy { 0 } else { 1 });
        }
        CommandMode::GrepHelp => {
            grep::print_grep_help(prog);
            return Ok(0);
        }
        CommandMode::SetupHelp => {
            setup::print_setup_help(prog);
            return Ok(0);
        }
        CommandMode::Setup(opts) => return setup::run_setup(prog, &opts),
        CommandMode::Grep(opts) => {
            let stdout = io::stdout();
            let is_tty = stdout.is_terminal();
            let mut out = BufWriter::with_capacity(64 * 1024, stdout.lock());
            return grep::run_grep(prog, opts, &mut out, is_tty);
        }
        _ => {}
    }

    let mut client = client::HelperClient::connect_or_spawn()?;
    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(64 * 1024, stdout.lock());

    match mode {
        CommandMode::Help
        | CommandMode::Version
        | CommandMode::Doctor
        | CommandMode::GrepHelp
        | CommandMode::SetupHelp
        | CommandMode::Setup(_)
        | CommandMode::Grep(_) => {
            unreachable!()
        }
        CommandMode::Info { json, agent } => {
            let reply = client.request(json!({"op": "info"}))?;
            if reply["ok"] != true {
                return Err(reply["message"].as_str().unwrap_or("info failed").into());
            }
            if agent {
                format::write_agent_info(&mut out, &reply).map_err(|e| e.to_string())?;
            } else if json {
                serde_json::to_writer(&mut out, &reply).map_err(|e| e.to_string())?;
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
                out.flush().map_err(|e| e.to_string())?;
            }
        }
        CommandMode::RootList { json } => {
            let reply = client.request(json!({"op": "roots"}))?;
            if reply["ok"] != true {
                return Err(reply["message"].as_str().unwrap_or("roots failed").into());
            }
            if json {
                serde_json::to_writer(&mut out, &reply).map_err(|e| e.to_string())?;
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
                serde_json::to_writer(&mut out, &reply).map_err(|e| e.to_string())?;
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
                serde_json::to_writer(&mut out, &reply).map_err(|e| e.to_string())?;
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
            if let Some(root) = root {
                req["root"] = root.to_string_lossy().into_owned().into();
            }
            let reply = client.request_waiting_for_base(req, !no_wait)?;
            if reply["ok"] != true {
                return Err(reply["message"]
                    .as_str()
                    .or_else(|| reply["error"].as_str())
                    .unwrap_or("grep_index failed")
                    .to_owned());
            }
            if json {
                serde_json::to_writer(&mut out, &reply).map_err(|e| e.to_string())?;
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
        CommandMode::Sizes {
            paths,
            json,
            agent,
            bytes,
            no_wait,
        } => {
            let str_paths: Vec<String> = paths
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let first = client.request_waiting_for_base(
                json!({
                    "op": "sizes",
                    "paths": str_paths,
                }),
                !no_wait,
            )?;
            let replies = if first["ok"] == true {
                vec![first]
            } else if first["error"] == "mixed_roots" {
                let mut per_path = Vec::with_capacity(str_paths.len());
                for p in &str_paths {
                    let r = client
                        .request_waiting_for_base(json!({"op": "sizes", "paths": [p]}), !no_wait)?;
                    if r["ok"] != true {
                        return Err(r["error"].as_str().unwrap_or("sizes failed").to_owned());
                    }
                    per_path.push(r);
                }
                per_path
            } else {
                return Err(first["error"].as_str().unwrap_or("sizes failed").to_owned());
            };
            if agent {
                format::write_agent_sizes(&mut out, &replies, bytes).map_err(|e| e.to_string())?;
            } else if bytes && !json {
                let failed = format::write_sizes_bytes(&mut out, &replies, prog)
                    .map_err(|e| e.to_string())?;
                if failed {
                    return Ok(1);
                }
            } else {
                format::write_sizes_output(&mut out, &replies, json).map_err(|e| e.to_string())?;
            }
        }
        CommandMode::Recent(opts) => {
            let (req, need_hidden) = build_find_or_recent_request(&opts, true)?;
            if need_hidden {
                client.ensure_hidden_ready(None)?;
            }
            let reply = client.request_waiting_for_base(req, !opts.no_wait)?;
            if reply["ok"] != true {
                return Err(reply["error"]
                    .as_str()
                    .unwrap_or("recent failed")
                    .to_owned());
            }
            if opts.agent {
                let scope = opts.scope.as_deref().and_then(|p| p.to_str());
                format::write_agent_recent(&mut out, &reply, scope).map_err(|e| e.to_string())?;
            } else {
                format::write_recent_output(&mut out, &reply, opts.json)
                    .map_err(|e| e.to_string())?;
            }
        }
        CommandMode::Find(opts) => {
            let (req, need_hidden) = build_find_or_recent_request(&opts, false)?;
            if need_hidden {
                client.ensure_hidden_ready(None)?;
            }
            let reply = client.request_waiting_for_base(req, !opts.no_wait)?;
            if reply["ok"] != true {
                return Err(reply["error"].as_str().unwrap_or("find failed").to_owned());
            }
            if opts.agent {
                let scope = opts.scope.as_deref().and_then(|p| p.to_str());
                format::write_agent_find(&mut out, &reply, scope).map_err(|e| e.to_string())?;
            } else {
                format::write_find_output(
                    &mut out,
                    &reply,
                    opts.json,
                    opts.dmenu,
                    opts.print0,
                    opts.long,
                )
                .map_err(|e| e.to_string())?;
            }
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
            parse_args(&argv(&["root"])).unwrap(),
            CommandMode::RootList { json: false }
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
        assert!(parse_args(&argv(&["root", "bogus"])).is_err());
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
            parse_args(&argv(&["doctor"])).unwrap(),
            CommandMode::Doctor
        ));
    }

    #[test]
    fn grep_flag_and_subcommands_dispatch_correctly() {
        assert!(matches!(
            parse_args(&argv(&["--grep"])).unwrap(),
            CommandMode::GrepHelp
        ));
        assert!(matches!(
            parse_args(&argv(&["grep"])).unwrap(),
            CommandMode::GrepHelp
        ));
        assert!(matches!(
            parse_args(&argv(&["g"])).unwrap(),
            CommandMode::GrepHelp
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
        assert_eq!(sizes(&["sizes", "-a", &dir_s]), (false, true, false));
        assert_eq!(sizes(&["sizes", "-j", &dir_s]), (true, false, false));
        assert_eq!(sizes(&["-b", "sizes", &dir_s]), (false, false, true));
        assert_eq!(sizes(&["-a", "-b", "sizes", &dir_s]), (false, true, true));
        assert_eq!(sizes(&["-j", "sizes"]), (true, false, false));
        assert_eq!(sizes(&["du", "-sh", &dir_s]), (false, false, false));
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
}
