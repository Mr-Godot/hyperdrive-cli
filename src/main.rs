#[cfg(unix)]
mod client;
mod format;
#[cfg(unix)]
mod grep;

#[cfg(not(unix))]
fn main() {
    let _ = format::format_bytes(0);
    eprintln!("hd: unix socket transport is supported on Linux and macOS");
    std::process::exit(1);
}

#[cfg(unix)]
fn main() {
    if let Err(err) = unix_main() {
        eprintln!("hd: {err}");
        std::process::exit(1);
    }
}

#[cfg(unix)]
use serde_json::{Value, json};
#[cfg(unix)]
use std::env;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::{self, BufWriter, Write};
#[cfg(unix)]
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
const DEFAULT_LIMIT: u64 = 50;
#[cfg(unix)]
const MAX_LIMIT: u64 = 2_000;
#[cfg(unix)]
const DEFAULT_AGENT_ARTIFACTS: [&str; 4] = ["target", "dist", ".venv", "__pycache__"];

#[cfg(unix)]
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

#[cfg(unix)]
enum CommandMode {
    Help,
    Version,
    Doctor,
    GrepHelp,
    Grep(grep::GrepOpts),
    Find(SearchOpts),
    Sizes {
        paths: Vec<PathBuf>,
        json: bool,
        agent: bool,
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
}

#[cfg(unix)]
const HELP: &str = "\
hd {VERSION} - instant file search (talks to hyperdrive-helper)

USAGE:
  hd [FLAGS] <WORDS...> [DIR]    search names (all words must match)
  hd g [FLAGS] <PATTERN> [DIR]   search file contents (= hd grep; 'hd g -h')
  hd recent [--since 5m] [DIR]   files changed or deleted recently
  hd sizes [DIR...]              folder size, file and folder counts
  hd status                      index root, coverage, entries
  hd doctor                      diagnose socket and helper setup
  hd root [list|add DIR|rm DIR]  manage indexed roots

EXAMPLES:
  hd invoice 2024                  names containing 'invoice' and '2024'
  hd -e pdf report ~/Documents     PDFs named *report* under ~/Documents
  hd -c -e rs -e toml config       .rs and .toml files under the current dir
  hd src/main                      words may match parent folders too
  hd -t d node_modules -l 5        first 5 folders named node_modules
  hd -H zshrc                      include dotfiles
  hd --size-min 1g -t f -L         big files, with size and age
  hd recent --since 10m -c         what changed here in the last 10 minutes
  hd g -e rs 'fn main'             .rs files under the current dir containing 'fn main'
  hd -a -c parser                  compact JSON for LLM agents
  nvim \"$(hd --dmenu -e md | fzf)\" pipe into a picker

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
      --recent             same as 'hd recent'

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
  HYPERDRIVE_SOCK          helper socket (default $XDG_RUNTIME_DIR/hyperdrive/hyperdrive.sock)
  HYPERDRIVE_HELPER        helper binary used for auto-start";

#[cfg(unix)]
fn print_help() {
    println!("{}", HELP.replace("{VERSION}", env!("CARGO_PKG_VERSION")));
}

#[cfg(unix)]
fn parse_kind(raw: &str) -> Result<&'static str, String> {
    match raw {
        "f" | "file" => Ok("file"),
        "d" | "dir" | "directory" | "folder" => Ok("dir"),
        "l" | "link" | "symlink" => Ok("link"),
        _ => Err(format!("invalid --type '{raw}' (expected f, d, or l)")),
    }
}

#[cfg(unix)]
fn parse_ext(raw: &str) -> Result<String, String> {
    let clean = raw.trim_start_matches('.');
    if clean.is_empty() || !clean.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(format!("invalid extension: '{raw}' (use e.g. -e rs)"));
    }
    Ok(clean.to_owned())
}

#[cfg(unix)]
fn parse_limit(raw: &str) -> Result<u64, String> {
    let n: u64 = raw
        .parse()
        .map_err(|_| format!("invalid limit: '{raw}' (use a number, e.g. -l 20)"))?;
    if n == 0 {
        return Err("limit must be >= 1".into());
    }
    Ok(n.min(MAX_LIMIT))
}

#[cfg(unix)]
fn canonical_dir(raw: &str) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    let resolved = fs::canonicalize(path)
        .map_err(|e| format!("cannot resolve path '{}': {e}", path.display()))?;
    if !resolved.is_dir() {
        return Err(format!("'{}' is not a directory", resolved.display()));
    }
    Ok(resolved)
}

#[cfg(unix)]
fn parse_args(args: &[String]) -> Result<CommandMode, String> {
    if args.is_empty() {
        return Ok(CommandMode::Help);
    }
    match args[0].as_str() {
        "-h" | "--help" | "help" => return Ok(CommandMode::Help),
        "-V" | "--version" | "version" => return Ok(CommandMode::Version),
        "doctor" => return Ok(CommandMode::Doctor),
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
        "recent" => {
            return Ok(match parse_search_opts(&args[1..], true)? {
                None => CommandMode::Help,
                Some(opts) => CommandMode::Recent(opts),
            });
        }
        _ => {}
    }

    let ddash = args.iter().position(|a| a == "--").unwrap_or(args.len());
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

#[cfg(unix)]
fn parse_root_subcommand(args: &[String]) -> Result<CommandMode, String> {
    let mut json = false;
    let mut pos = Vec::new();
    for a in args {
        match a.as_str() {
            "-j" | "--json" | "-a" | "--agent" => json = true,
            "-h" | "--help" => return Ok(CommandMode::Help),
            _ => pos.push(a.as_str()),
        }
    }
    match pos.first().copied().unwrap_or("list") {
        "list" | "ls" => Ok(CommandMode::RootList { json }),
        "add" => {
            let Some(&raw) = pos.get(1) else {
                return Err("expected 'hd root add <PATH>'".into());
            };
            let path = canonical_dir(raw)?;
            Ok(CommandMode::RootAdd { path, json })
        }
        "remove" | "rm" => {
            let Some(&raw) = pos.get(1) else {
                return Err("expected 'hd root remove <PATH>'".into());
            };
            let path = fs::canonicalize(raw).unwrap_or_else(|_| PathBuf::from(raw));
            Ok(CommandMode::RootRemove { path, json })
        }
        other => Err(format!(
            "unknown root subcommand '{other}' (expected list, add, remove)"
        )),
    }
}

#[cfg(unix)]
fn parse_sizes_subcommand(args: &[String]) -> Result<CommandMode, String> {
    let mut json = false;
    let mut agent = false;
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
            "-j" | "--json" => json = true,
            "-a" | "--agent" => agent = true,
            "--no-wait" => no_wait = true,
            "-h" | "--help" => return Ok(CommandMode::Help),
            s if s.starts_with('-') => return Err(format!("unknown sizes flag: {s}")),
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
        no_wait,
    })
}

#[cfg(unix)]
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
                    return Err(format!("unknown flag: {s} (see 'hd --help')"));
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

#[cfg(unix)]
fn path_contains_dot_component(path: &Path) -> bool {
    path.components().any(
        |c| matches!(c, Component::Normal(name) if name.as_encoded_bytes().first() == Some(&b'.')),
    )
}

#[cfg(unix)]
fn build_find_or_recent_request(
    opts: &SearchOpts,
    is_recent: bool,
) -> Result<(Value, bool), String> {
    let mut words: Vec<String> = Vec::new();
    let mut auto_words_in_path = opts.words_in_path;

    for token in &opts.positionals {
        if token.contains('/') {
            auto_words_in_path = true;
            for part in token.split('/').filter(|p| !p.trim().is_empty()) {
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

#[cfg(unix)]
fn unix_main() -> Result<(), String> {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let mode = parse_args(&raw_args)?;

    match mode {
        CommandMode::Help => {
            print_help();
            return Ok(());
        }
        CommandMode::Version => {
            println!("hd {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        CommandMode::Doctor => {
            let (report, healthy) = client::doctor_report();
            println!("{report}");
            if !healthy {
                std::process::exit(1);
            }
            return Ok(());
        }
        CommandMode::GrepHelp => {
            println!("{}", grep::GREP_HELP);
            return Ok(());
        }
        _ => {}
    }

    let mut client = client::HelperClient::connect_or_spawn()?;
    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(64 * 1024, stdout.lock());

    match mode {
        CommandMode::Help | CommandMode::Version | CommandMode::Doctor | CommandMode::GrepHelp => {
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
                writeln!(
                    out,
                    "root {}: {}",
                    reply["root"].as_str().unwrap_or("-"),
                    reply["status"].as_str().unwrap_or("ok")
                )
                .map_err(|e| e.to_string())?;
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
                writeln!(
                    out,
                    "removed root {} (closed={})",
                    reply["root"].as_str().unwrap_or("-"),
                    reply["closed"].as_bool().unwrap_or(false)
                )
                .map_err(|e| e.to_string())?;
            }
            out.flush().map_err(|e| e.to_string())?;
        }
        CommandMode::Sizes {
            paths,
            json,
            agent,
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
                format::write_agent_sizes(&mut out, &replies).map_err(|e| e.to_string())?;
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
        CommandMode::Grep(opts) => {
            let (req, need_hidden) = grep::build_grep_request(&opts);
            if need_hidden {
                client.ensure_hidden_ready(None)?;
            }
            let reply = client.request_waiting_for_base(req, !opts.no_wait)?;
            if reply["ok"] != true {
                return Err(grep::grep_error(&reply));
            }
            grep::write_grep_output(&mut out, &reply, &opts).map_err(|e| e.to_string())?;
            if !opts.agent && !opts.json {
                for note in grep::grep_notes(&reply) {
                    eprintln!("hd: {note}");
                }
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

    Ok(())
}

#[cfg(all(test, unix))]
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
        assert_eq!(opts.scope, Some(fs::canonicalize(&dir).unwrap()));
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
}
