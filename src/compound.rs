//! `EXP-W18-1`: 1-call compound query pipeline (`+` and `hyp q`) sharing a single `HelperClient`
//! socket, `-c` per-file array collapse, and `-.` visible/hidden/redacted file partitioning.
//!
//! Opt out of all `compound` features at runtime with `HYP_NO_COMPOUND=1` for single-binary A/B.

use crate::client;
use crate::grep::{GrepOpts, Output};
use crate::template_fold::is_definition_line;
use crate::toon_sigil::split_agent_line;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};

/// Most clauses allowed in one `+` / `hyp q` pipeline.
pub const MAX_CLAUSES: usize = 8;
/// Single-scope `-c` collapses its per-file `f` array above this file count (when `-N` is unset).
pub const COUNT_COLLAPSE_FILE_THRESHOLD: u64 = 8;
/// Minimum matching file count before collapsed `-c` summaries attach an `exts=` histogram.
pub const COUNT_EXTS_MIN_FILES: u64 = 5;
const COUNT_EXTS_TOP_K: usize = 3;

pub const SUBCOMMAND_HEADS: [&str; 30] = [
    "g",
    "grep",
    "sizes",
    "du",
    "recent",
    "find",
    "files",
    "status",
    "info",
    "roots",
    "root",
    "map",
    "blast",
    "patch",
    "pack",
    "slice",
    "FILE",
    "file",
    "read",
    "dedup",
    "savings",
    "trace",
    "diag",
    "impact",
    "diff-blast",
    "run",
    "brief",
    "context",
    "rename",
    "revert",
];

const GREP_VALUE_LONG_FLAGS: [&str; 24] = [
    "--dir",
    "--scope",
    "--ext",
    "--extension",
    "--type",
    "--glob",
    "--include",
    "--not-glob",
    "--exclude",
    "--exclude-dir",
    "--name-is",
    "--since",
    "--changed-within",
    "--max-filesize",
    "--token-budget",
    "--limit",
    "--max-files",
    "--max-results",
    "--max-count",
    "--max-columns",
    "--offset",
    "--context",
    "--after-context",
    "--before-context",
];

const FIND_VALUE_FLAGS: [&str; 24] = [
    "-e",
    "--ext",
    "--extension",
    "-t",
    "--type",
    "-g",
    "--glob",
    "--not-glob",
    "--name-is",
    "--exact",
    "-E",
    "--exclude",
    "--not-word",
    "--prefix",
    "--suffix",
    "--size-min",
    "--size-max",
    "--mtime-min",
    "--mtime-max",
    "--changed-within",
    "--since",
    "-d",
    "--dir",
    "--scope",
];

const FIND_VALUE_FLAGS_EXTRA: [&str; 6] = [
    "--search-path",
    "-l",
    "-n",
    "--limit",
    "--max-results",
    "--offset",
];

/// Runtime A/B kill switch: `HYP_NO_COMPOUND=1` disables `+` / `hyp q`, `-c` collapse, and `-.`
/// visibility partitioning.
pub fn disabled() -> bool {
    std::env::var_os("HYP_NO_COMPOUND").is_some_and(|v| v == "1")
}

/// What `detect_compound` found in raw CLI arguments.
#[derive(Debug, PartialEq, Eq)]
pub enum CompoundPlan {
    Help {
        human: bool,
        help_full: bool,
    },
    Clauses {
        clauses: Vec<Vec<String>>,
        global_human: bool,
        global_toon: bool,
    },
}

pub fn compound_help_text(prog: &str) -> String {
    format!(
        "\
{prog} q - run 1..={MAX_CLAUSES} commands over one helper socket (or chain with '+')

USAGE:
  {prog} <CMD1> + <CMD2> [+ <CMD3>...]
  {prog} q <CMD1> + <CMD2> [+ <CMD3>...]

EXAMPLES:
  {prog} g -c PAT dir1 dir2 + sizes dir1 dir2
  {prog} q g -c PAT dir1 dir2 + sizes dir1 dir2
  {prog} g 'A|B' src + recent --since 10m src

ENVIRONMENT:
  HYP_NO_COMPOUND=1        disable '+', 'q', '-c' collapse and '-.' partition"
    )
}

pub fn print_compound_help(prog: &str) {
    println!("{}", compound_help_text(prog));
}

fn skip_leading_output_flags(args: &[String]) -> &[String] {
    let mut i = 0;
    while i < args.len() && matches!(args[i].as_str(), "--human" | "--help-full" | "--toon") {
        i += 1;
    }
    &args[i..]
}

fn is_compound_head(tok: &str) -> bool {
    if tok == "-G" || SUBCOMMAND_HEADS.contains(&tok) {
        return true;
    }
    tok.strip_prefix("--")
        .is_some_and(|bare| SUBCOMMAND_HEADS.contains(&bare) || matches!(bare, "setup" | "doctor"))
}

fn starts_with_subcommand_head(args: &[String]) -> bool {
    let body = skip_leading_output_flags(args);
    let Some(first) = body.first().map(String::as_str) else {
        return false;
    };
    if is_compound_head(first) {
        return true;
    }
    if let Some(k) = body
        .iter()
        .position(|a| matches!(a.as_str(), "sizes" | "--sizes" | "--du"))
        && k > 0
        && body[..k].iter().all(|a| crate::is_sizes_flag(a))
    {
        return true;
    }
    false
}

/// Checks whether a `g`/`grep` clause already has at least one pattern and does not end on a
/// flag expecting a value, so `hyp g + src/` or `hyp g -e + sizes` never mis-splits a literal `+`.
fn grep_clause_can_end(body: &[String]) -> bool {
    let mut i = 1;
    let mut has_pattern = false;
    while i < body.len() {
        let arg = body[i].as_str();
        if arg == "--" {
            return has_pattern || i + 1 < body.len();
        }
        if let Some((flag, _)) = arg.strip_prefix("--").and_then(|s| s.split_once('=')) {
            if matches!(flag, "pattern" | "regexp") {
                has_pattern = true;
            }
            i += 1;
            continue;
        }
        if matches!(arg, "--pattern" | "--regexp") {
            if i + 1 >= body.len() {
                return false;
            }
            has_pattern = true;
            i += 2;
            continue;
        }
        if GREP_VALUE_LONG_FLAGS.contains(&arg) {
            if i + 1 >= body.len() {
                return false;
            }
            i += 2;
            continue;
        }
        if matches!(arg, "--color" | "--colour") {
            if let Some(next) = body.get(i + 1)
                && matches!(next.as_str(), "auto" | "always" | "never")
            {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            let cluster = &arg[1..];
            let mut needs_next = false;
            for (pos, ch) in cluster.char_indices() {
                let rest = &cluster[pos + ch.len_utf8()..];
                if matches!(ch, 'e' | 'P') {
                    if rest.is_empty() {
                        if i + 1 >= body.len() {
                            return false;
                        }
                        needs_next = true;
                    }
                    has_pattern = true;
                    break;
                }
                if matches!(ch, 'A' | 'B' | 'C' | 'N' | 'M' | 'm' | 't' | 'g' | 'd') {
                    if rest.is_empty() {
                        if i + 1 >= body.len() {
                            return false;
                        }
                        needs_next = true;
                    }
                    break;
                }
            }
            i += if needs_next { 2 } else { 1 };
            continue;
        }
        has_pattern = true;
        i += 1;
    }
    has_pattern
}

fn find_clause_can_end(body: &[String]) -> bool {
    let mut i = 1;
    while i < body.len() {
        let arg = body[i].as_str();
        if arg == "--" {
            return true;
        }
        if FIND_VALUE_FLAGS.contains(&arg) || FIND_VALUE_FLAGS_EXTRA.contains(&arg) {
            if i + 1 >= body.len() {
                return false;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    true
}

fn blast_clause_can_end(body: &[String]) -> bool {
    let mut i = 1;
    let mut has_symbol = false;
    while i < body.len() {
        let arg = body[i].as_str();
        if arg == "--" {
            return i + 1 < body.len();
        }
        if matches!(
            arg,
            "--depth"
                | "-d"
                | "--dir"
                | "--scope"
                | "-e"
                | "--ext"
                | "--extension"
                | "-g"
                | "--glob"
                | "--include"
                | "--budget"
        ) {
            if i + 1 >= body.len() {
                return false;
            }
            i += 2;
            continue;
        }
        if !arg.starts_with('-') {
            has_symbol = true;
        }
        i += 1;
    }
    has_symbol
}

fn slice_clause_can_end(body: &[String]) -> bool {
    let mut i = 1;
    let mut has_spec = false;
    while i < body.len() {
        let arg = body[i].as_str();
        if arg == "--" {
            return has_spec || i + 1 < body.len();
        }
        if matches!(
            arg,
            "-b" | "--budget" | "--token-budget" | "-C" | "--context" | "-d" | "--dir" | "--scope"
        ) {
            if i + 1 >= body.len() {
                return false;
            }
            i += 2;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            i += 1;
            continue;
        }
        has_spec = true;
        i += 1;
    }
    has_spec
}

fn clause_can_end_before_plus(cur: &[String]) -> bool {
    let body = skip_leading_output_flags(cur);
    let Some(raw_head) = body.first().map(String::as_str) else {
        return false;
    };
    let head = if raw_head == "-G" {
        "grep"
    } else {
        raw_head.strip_prefix("--").unwrap_or(raw_head)
    };
    match head {
        "g" | "grep" => grep_clause_can_end(body),
        "find" | "files" | "recent" => find_clause_can_end(body),
        "blast" => blast_clause_can_end(body),
        "patch" => crate::patch_check::clause_can_end_before_plus(body),
        "slice" | "FILE" | "file" | "read" => slice_clause_can_end(body),
        "trace" | "diag" => crate::trace_diag::clause_can_end_before_plus(body),
        "impact" | "diff-blast" => crate::impact::clause_can_end_before_plus(body),
        "run" => crate::run_compress::clause_can_end_before_plus(body),
        "brief" | "context" => crate::brief::clause_can_end_before_plus(body),
        "rename" => crate::rename::clause_can_end_before_plus(body),
        _ => true,
    }
}

fn split_on_plus(args: &[String], explicit_q: bool) -> Result<Vec<Vec<String>>, String> {
    let mut clauses: Vec<Vec<String>> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut in_ddash = false;

    for (i, arg) in args.iter().enumerate() {
        if arg == "--" {
            in_ddash = true;
            cur.push(arg.clone());
            continue;
        }
        if !in_ddash && arg == "+" {
            let right = &args[i + 1..];
            if right.is_empty() {
                if explicit_q && !cur.is_empty() {
                    return Err("empty clause after '+'".into());
                }
                cur.push(arg.clone());
                continue;
            }
            if !cur.is_empty()
                && (explicit_q || starts_with_subcommand_head(&cur))
                && starts_with_subcommand_head(right)
                && clause_can_end_before_plus(&cur)
            {
                clauses.push(std::mem::take(&mut cur));
                in_ddash = false;
                continue;
            }
        }
        cur.push(arg.clone());
    }
    if !cur.is_empty() {
        clauses.push(cur);
    }
    if clauses.len() > MAX_CLAUSES {
        return Err(format!(
            "too many compound clauses: {} (max {MAX_CLAUSES})",
            clauses.len()
        ));
    }
    Ok(clauses)
}

fn is_quoted_subcommand(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some(first) = trimmed.split_whitespace().next() else {
        return false;
    };
    is_compound_head(first) || crate::is_sizes_flag(first)
}

/// Minimal shell-style word splitter for `hyp q "g -c PAT d1" "sizes d1"`.
fn split_shell_words(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    cur.push(c);
                }
            }
            Some('"') => {
                if c == '"' {
                    quote = None;
                } else if c == '\\' {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                } else {
                    cur.push(c);
                }
            }
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    in_token = true;
                }
                '\\' => {
                    in_token = true;
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if in_token {
                        out.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                }
                _ => {
                    cur.push(c);
                    in_token = true;
                }
            },
            _ => unreachable!(),
        }
    }
    if quote.is_some() {
        return Err(format!("unclosed quote in compound clause: {raw}"));
    }
    if in_token {
        out.push(cur);
    }
    Ok(out)
}

/// Detects whether raw CLI arguments invoke a compound pipeline (`hyp q ...` or `... + ...`).
pub fn detect_compound(raw: &[String]) -> Result<Option<CompoundPlan>, String> {
    if disabled() || raw.is_empty() {
        return Ok(None);
    }
    let mut prefix_human = false;
    let mut prefix_help_full = false;
    let mut prefix_toon = false;
    let mut start = 0;
    while start < raw.len() {
        match raw[start].as_str() {
            "--human" => prefix_human = true,
            "--help-full" => prefix_help_full = true,
            "--toon" => prefix_toon = true,
            _ => break,
        }
        start += 1;
    }
    let rest = &raw[start..];
    if rest.is_empty() {
        return Ok(None);
    }
    if rest[0] == "--q" || (rest[0] == "q" && rest.len() >= 2) {
        let q_args = &rest[1..];
        if q_args.is_empty()
            || matches!(
                q_args,
                [a] if matches!(a.as_str(), "-h" | "--help" | "--help-full")
            )
        {
            return Ok(Some(CompoundPlan::Help {
                human: prefix_human,
                help_full: prefix_help_full || q_args.iter().any(|a| a == "--help-full"),
            }));
        }
        let plus_clauses = split_on_plus(q_args, true)?;
        if plus_clauses.len() >= 2 {
            return Ok(Some(CompoundPlan::Clauses {
                clauses: plus_clauses,
                global_human: prefix_human,
                global_toon: prefix_toon,
            }));
        }
        if q_args.len() >= 2
            && q_args.iter().any(|s| s.chars().any(char::is_whitespace))
            && q_args.iter().all(|s| is_quoted_subcommand(s))
        {
            if q_args.len() > MAX_CLAUSES {
                return Err(format!(
                    "too many compound clauses: {} (max {MAX_CLAUSES})",
                    q_args.len()
                ));
            }
            let mut clauses = Vec::with_capacity(q_args.len());
            for item in q_args {
                let words = split_shell_words(item)?;
                if !words.is_empty() {
                    clauses.push(words);
                }
            }
            if !clauses.is_empty() {
                return Ok(Some(CompoundPlan::Clauses {
                    clauses,
                    global_human: prefix_human,
                    global_toon: prefix_toon,
                }));
            }
        }
        return Ok(Some(CompoundPlan::Clauses {
            clauses: vec![q_args.to_vec()],
            global_human: prefix_human,
            global_toon: prefix_toon,
        }));
    }

    if !rest.iter().any(|a| a == "+") {
        return Ok(None);
    }
    let clauses = split_on_plus(rest, false)?;
    if clauses.len() >= 2 {
        return Ok(Some(CompoundPlan::Clauses {
            clauses,
            global_human: prefix_human,
            global_toon: prefix_toon,
        }));
    }
    Ok(None)
}

/// Execution parameters for running a compound pipeline cleanly into an arbitrary writer
/// (either CLI stdout or an in-process buffer for `hyperdrive-mcp`).
pub(crate) struct CompoundRunCtx<'a> {
    pub cwd: &'a Path,
    pub in_agent_env: bool,
    pub env_fmt: Option<crate::toon_sigil::AgentFormat>,
    pub hyp_output: Option<crate::toon_sigil::HypOutputPref>,
    pub default_human: bool,
    pub force_json: bool,
    pub raw_json: bool,
    pub headless: bool,
    pub is_tty: bool,
    pub dedup_override: Option<crate::session_dedup::DedupPolicy>,
}

/// Runs a detected compound plan over one shared `HelperClient` socket and stdout writer.
pub fn run_compound(
    prog: &str,
    plan: CompoundPlan,
    in_agent_env: bool,
) -> Result<i32, (i32, String)> {
    let stdout = io::stdout();
    let is_tty = stdout.is_terminal();
    let mut writer = BufWriter::with_capacity(64 * 1024, stdout.lock());
    let mut shared_client: Option<client::HelperClient> = None;
    let mut tried_connect = false;
    let ctx = CompoundRunCtx {
        cwd: Path::new("."),
        in_agent_env,
        env_fmt: crate::toon_sigil::env_agent_format(),
        hyp_output: crate::toon_sigil::env_hyp_output(),
        default_human: false,
        force_json: false,
        raw_json: false,
        headless: false,
        is_tty,
        dedup_override: None,
    };
    run_compound_with_writer(
        prog,
        plan,
        &mut writer,
        &mut shared_client,
        &mut tried_connect,
        ctx,
    )
}

pub(crate) fn run_compound_with_writer(
    prog: &str,
    plan: CompoundPlan,
    dest: &mut impl Write,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
    ctx: CompoundRunCtx<'_>,
) -> Result<i32, (i32, String)> {
    match plan {
        CompoundPlan::Help { human, help_full } => {
            let effective_human = human || ctx.default_human;
            if !effective_human && !help_full && ctx.in_agent_env {
                writeln!(dest, "{}", crate::agent_help(prog)).map_err(|e| (1, e.to_string()))?;
            } else {
                writeln!(dest, "{}", compound_help_text(prog)).map_err(|e| (1, e.to_string()))?;
            }
            dest.flush().map_err(|e| (1, e.to_string()))?;
            Ok(0)
        }
        CompoundPlan::Clauses {
            clauses,
            global_human,
            global_toon,
        } => {
            // Parse every clause upfront so usage errors abort cleanly before emitting output.
            let mut parsed = Vec::with_capacity(clauses.len());
            let mut last_grep_dir_scopes: Option<Vec<PathBuf>> = None;
            for raw_clause in &clauses {
                let (mut args, clause_human, clause_help_full) =
                    crate::take_output_flags(raw_clause);
                let clause_toon = crate::take_toon_flag(&mut args);
                let clause_dedup =
                    crate::merge_dedup(crate::take_dedup_flags(&mut args), ctx.dedup_override);
                let human = global_human || clause_human || ctx.default_human;
                let err_code = if crate::is_grep_invocation(&args) {
                    2
                } else {
                    1
                };
                let mut mode = parse_clause_at(&args, ctx.cwd)
                    .map_err(|e| (crate::parse_error_code(&args, &e), e))?;
                if ctx.headless {
                    crate::guard_headless_mode(&mode).map_err(|e| (err_code, e))?;
                }
                crate::apply_hyp_output_pref(
                    &mut mode,
                    global_toon || clause_toon,
                    human,
                    ctx.in_agent_env,
                    ctx.hyp_output,
                );
                if !human && ctx.in_agent_env {
                    crate::apply_auto_agent_at(&mut mode, ctx.cwd);
                }
                crate::apply_toon_format(
                    &mut mode,
                    global_toon || clause_toon,
                    human,
                    ctx.in_agent_env,
                    ctx.env_fmt,
                );
                if !human && ctx.force_json {
                    crate::apply_json_override(&mut mode, ctx.raw_json);
                }
                match &mut mode {
                    crate::CommandMode::Grep(g) => {
                        if g.explicit_scopes {
                            let dirs: Vec<PathBuf> =
                                g.scopes.iter().filter(|p| p.is_dir()).cloned().collect();
                            last_grep_dir_scopes = (!dirs.is_empty()).then_some(dirs);
                        } else {
                            last_grep_dir_scopes = None;
                        }
                    }
                    crate::CommandMode::Sizes {
                        paths,
                        explicit_paths,
                        ..
                    } if !*explicit_paths => {
                        if let Some(inherited) = &last_grep_dir_scopes {
                            *paths = inherited.clone();
                        }
                    }
                    _ => {}
                }
                let label = clause_label(&args);
                parsed.push((mode, human, clause_help_full, err_code, label, clause_dedup));
            }

            let hints: Vec<crate::savings::SavingsHint> = parsed
                .iter()
                .filter_map(|(m, _, _, _, _, _)| crate::savings::hint_for_mode(m))
                .collect();
            let mut out = crate::savings::CountingWriter(dest, 0);
            let mut any_zero = false;
            let mut first_nonzero: Option<i32> = None;
            let mut patch_fail_rc: Option<i32> = None;
            let total_clauses = parsed.len();
            let merge_toon = total_clauses >= 2;

            if merge_toon {
                let mut executed: Vec<ExecutedClause> = Vec::with_capacity(total_clauses);
                let mut iter = parsed.into_iter().peekable();
                while let Some((mode, human, help_full, err_code, label, clause_dedup)) =
                    iter.next()
                {
                    if matches!(mode, crate::CommandMode::Patch(_))
                        && matches!(iter.peek(), Some((crate::CommandMode::Patch(_), ..)))
                    {
                        let crate::CommandMode::Patch(first_opts) = mode else {
                            unreachable!()
                        };
                        let mut fused = vec![first_opts];
                        let mut run_err_code = err_code;
                        while matches!(iter.peek(), Some((crate::CommandMode::Patch(_), ..))) {
                            let Some((crate::CommandMode::Patch(next_opts), _, _, ec, _, _)) =
                                iter.next()
                            else {
                                unreachable!()
                            };
                            run_err_code = ec;
                            fused.push(next_opts);
                        }
                        let mut clause_buf: Vec<u8> = Vec::with_capacity(1024);
                        let code = crate::patch_check::run_fused_patch_clauses(
                            fused,
                            ctx.cwd,
                            &mut clause_buf,
                            shared_client,
                            tried_connect,
                        )
                        .map_err(|e| (run_err_code, e))?;
                        let stripped_toon = if clause_buf.is_empty() {
                            None
                        } else {
                            strip_toon_end_lines(&clause_buf)
                        };
                        executed.push(ExecutedClause {
                            is_grep: false,
                            label: "patch".to_owned(),
                            pattern_tag: None,
                            err_code: run_err_code,
                            buf: clause_buf,
                            stripped_toon,
                        });
                        if code == 0 {
                            any_zero = true;
                        } else {
                            if first_nonzero.is_none() {
                                first_nonzero = Some(code);
                            }
                            if patch_fail_rc.is_none() {
                                patch_fail_rc = Some(code);
                            }
                        }
                        continue;
                    }
                    if !human
                        && !help_full
                        && ctx.in_agent_env
                        && matches!(
                            mode,
                            crate::CommandMode::Help | crate::CommandMode::GrepHelp
                        )
                    {
                        let help_buf = format!("{}\n", crate::agent_help(prog)).into_bytes();
                        executed.push(ExecutedClause {
                            is_grep: false,
                            label,
                            pattern_tag: None,
                            err_code,
                            buf: help_buf,
                            stripped_toon: None,
                        });
                        any_zero = true;
                        continue;
                    }
                    let is_grep = matches!(mode, crate::CommandMode::Grep(_));
                    let is_patch = matches!(mode, crate::CommandMode::Patch(_));
                    let pattern_tag = grep_pattern_tag(&mode);
                    let mut clause_buf: Vec<u8> = Vec::with_capacity(1024);
                    let code = crate::run_mode_with_dedup(
                        prog,
                        mode,
                        &mut clause_buf,
                        ctx.is_tty,
                        shared_client,
                        tried_connect,
                        clause_dedup,
                    )
                    .map_err(|e| (err_code, e))?;
                    let stripped_toon = if clause_buf.is_empty() {
                        None
                    } else {
                        strip_toon_end_lines(&clause_buf)
                    };
                    executed.push(ExecutedClause {
                        is_grep,
                        label,
                        pattern_tag,
                        err_code,
                        buf: clause_buf,
                        stripped_toon,
                    });
                    if code == 0 {
                        any_zero = true;
                    } else {
                        if first_nonzero.is_none() {
                            first_nonzero = Some(code);
                        }
                        if is_patch && patch_fail_rc.is_none() {
                            patch_fail_rc = Some(code);
                        }
                    }
                }
                emit_merged_clauses(&executed, &mut out)?;
            } else {
                for (mode, human, help_full, err_code, _label, clause_dedup) in parsed {
                    if !human
                        && !help_full
                        && ctx.in_agent_env
                        && matches!(
                            mode,
                            crate::CommandMode::Help | crate::CommandMode::GrepHelp
                        )
                    {
                        writeln!(out, "{}", crate::agent_help(prog))
                            .map_err(|e| (err_code, e.to_string()))?;
                        out.flush().map_err(|e| (err_code, e.to_string()))?;
                        any_zero = true;
                        continue;
                    }
                    let code = crate::run_mode_with_dedup(
                        prog,
                        mode,
                        &mut out,
                        ctx.is_tty,
                        shared_client,
                        tried_connect,
                        clause_dedup,
                    )
                    .map_err(|e| (err_code, e))?;
                    if code == 0 {
                        any_zero = true;
                    } else if first_nonzero.is_none() {
                        first_nonzero = Some(code);
                    }
                }
            }
            out.flush().map_err(|e| (1, e.to_string()))?;
            if !hints.is_empty() && (any_zero || first_nonzero == Some(1)) {
                crate::savings::record_batch(&hints, out.1);
            }
            if let Some(rc) = patch_fail_rc {
                Ok(rc)
            } else if any_zero {
                Ok(0)
            } else {
                Ok(first_nonzero.unwrap_or(0))
            }
        }
    }
}

struct ExecutedClause {
    is_grep: bool,
    label: String,
    pattern_tag: Option<String>,
    err_code: i32,
    buf: Vec<u8>,
    stripped_toon: Option<String>,
}

struct HoistPlan {
    base_tok: String,
    scanned_tok: Option<String>,
    hidden_tok: Option<String>,
    exact: bool,
    hid0: bool,
    hoisted_indices: Vec<usize>,
}

fn grep_pattern_tag(mode: &crate::CommandMode) -> Option<String> {
    let crate::CommandMode::Grep(g) = mode else {
        return None;
    };
    if !g.patterns.is_empty() {
        return None;
    }
    let pat = g.pattern.as_deref()?;
    if pat.is_empty() || pat.len() > 48 || pat.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(pat.to_owned())
}

fn split_toon_header_tokens(header_line: &str) -> Vec<String> {
    let rest = header_line.strip_prefix("# ").unwrap_or(header_line);
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in rest.chars() {
        if in_quotes {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
            cur.push(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn parse_base_path_from_token(base_tok: &str) -> PathBuf {
    let raw = base_tok.strip_prefix("base=").unwrap_or(base_tok);
    if raw.starts_with('"')
        && let Ok(s) = serde_json::from_str::<String>(raw)
    {
        return PathBuf::from(s);
    }
    PathBuf::from(raw)
}

fn try_hoist_plan(executed: &[ExecutedClause]) -> Option<HoistPlan> {
    executed.first()?.stripped_toon.as_ref()?;
    let mut grep_entries: Vec<(usize, String, Vec<String>)> = Vec::new();
    let mut base_counts: HashMap<String, usize> = HashMap::new();
    for (idx, cl) in executed.iter().enumerate() {
        if !cl.is_grep {
            continue;
        }
        let Some(text) = cl.stripped_toon.as_deref() else {
            continue;
        };
        let first = text.lines().next()?;
        if !first.starts_with("# ") {
            continue;
        }
        let toks = split_toon_header_tokens(first);
        let Some(btok) = toks.iter().find(|t| t.starts_with("base=")).cloned() else {
            continue;
        };
        *base_counts.entry(btok.clone()).or_insert(0) += 1;
        grep_entries.push((idx, btok, toks));
    }
    // Require >= 2 TOON `g` clauses sharing an identical `base=` token (so disjoint multi-dir
    // batches like `g -c PAT dir_a + g -c PAT dir_b` keep their exact unhoisted framing).
    let (base_tok, _) = base_counts
        .into_iter()
        .filter(|(_, count)| *count >= 2)
        .max_by(|(a_tok, a_cnt), (b_tok, b_cnt)| {
            a_cnt.cmp(b_cnt).then_with(|| b_tok.len().cmp(&a_tok.len()))
        })?;
    let base_root = parse_base_path_from_token(&base_tok);
    let mut hoisted_indices = Vec::new();
    let mut matching_base_headers: Vec<&Vec<String>> = Vec::new();
    for (idx, btok, toks) in &grep_entries {
        let cur_path = parse_base_path_from_token(btok);
        if btok == &base_tok || cur_path.starts_with(&base_root) {
            hoisted_indices.push(*idx);
            matching_base_headers.push(toks);
        }
    }
    if hoisted_indices.len() < 2 {
        return None;
    }
    let scanned_tok = matching_base_headers[0]
        .iter()
        .find(|t| t.starts_with("scanned="))
        .filter(|s| {
            matching_base_headers
                .iter()
                .all(|h| h.iter().any(|t| t == *s))
        })
        .cloned();
    let hidden_tok = matching_base_headers[0]
        .iter()
        .find(|t| t.starts_with("hidden="))
        .filter(|s| {
            matching_base_headers
                .iter()
                .all(|h| h.iter().any(|t| t == *s))
        })
        .cloned();
    let exact = matching_base_headers
        .iter()
        .all(|h| h.iter().any(|t| t == "exact"));
    let hid0 = matching_base_headers
        .iter()
        .all(|h| h.iter().any(|t| t == "hid=0"));
    Some(HoistPlan {
        base_tok,
        scanned_tok,
        hidden_tok,
        exact,
        hid0,
        hoisted_indices,
    })
}

fn format_clause_refs(counts: &BTreeMap<usize, usize>, files: usize) -> String {
    let total: usize = counts.values().sum();
    let clauses: Vec<String> = counts.keys().map(|c| c.to_string()).collect();
    let ref_word = if total == 1 { "ref" } else { "refs" };
    let clause_part = if clauses.len() == 1 {
        format!("clause {}", clauses[0])
    } else {
        format!("clauses {}", clauses.join(","))
    };
    if files >= 2 {
        format!("+{total} {ref_word} in {files} files already shown in {clause_part}")
    } else {
        format!("+{total} {ref_word} already shown in {clause_part}")
    }
}

fn flush_collapsed_files(
    out: &mut Vec<String>,
    files: &mut Vec<String>,
    counts: &mut BTreeMap<usize, usize>,
) {
    if files.is_empty() {
        return;
    }
    let summary = format_clause_refs(counts, files.len());
    if files.len() == 1 {
        out.push(format!("# {} ({summary})", files[0]));
    } else {
        out.push(format!("# ({summary})"));
    }
    files.clear();
    counts.clear();
}

fn parse_grep_file_header(line: &str) -> Option<(&str, bool)> {
    if line.starts_with('#') || split_agent_line(line).is_some() || !line.ends_with(':') {
        return None;
    }
    let body = line.strip_suffix(':')?.trim_end();
    let no_count = if let Some(pos) = body.rfind(" (")
        && let Some(num_str) = body[pos + 2..].strip_suffix(')')
        && num_str.parse::<u64>().is_ok()
    {
        body[..pos].trim_end()
    } else {
        body
    };
    let (rel, has_def) = crate::toon_sigil::strip_toon_file_badge(no_count);
    Some((rel.trim_end(), has_def))
}

fn resolve_prefix_alias(rel: &str, prefixes: &HashMap<String, String>) -> String {
    if let Some((alias, tail)) = rel.split_once('/')
        && let Some(dir) = prefixes.get(alias)
    {
        return format!("{dir}/{tail}");
    }
    rel.to_owned()
}

fn parse_refs_code_line(line: &str) -> Option<(&str, u64, &str)> {
    if line.starts_with('#') {
        return None;
    }
    let (head, body) = line.split_once(": ")?;
    let (rel, num_s) = head.rsplit_once(':')?;
    if rel.is_empty() {
        return None;
    }
    let num: u64 = num_s.parse().ok()?;
    Some((rel, num, body))
}

fn dedup_hoisted_grep_body(
    clause_num: usize,
    clause_base: &Path,
    lines: &[&str],
    seen_non_def: &mut HashMap<(PathBuf, u64), (usize, String)>,
) -> Vec<String> {
    let mut prefixes: HashMap<String, String> = HashMap::new();
    let mut p_line_idx: Option<usize> = None;
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut collapsed_files: Vec<String> = Vec::new();
    let mut collapsed_counts: BTreeMap<usize, usize> = BTreeMap::new();
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        if let Some(p_rest) = line.strip_prefix("# p ") {
            flush_collapsed_files(&mut out, &mut collapsed_files, &mut collapsed_counts);
            for tok in p_rest.split_whitespace() {
                if let Some((k, v)) = tok.split_once('=')
                    && k.starts_with('@')
                {
                    prefixes.insert(k.to_owned(), v.trim_matches('"').to_owned());
                }
            }
            p_line_idx = Some(out.len());
            out.push(line.to_owned());
            i += 1;
            continue;
        }

        if line == "# refs:" {
            flush_collapsed_files(&mut out, &mut collapsed_files, &mut collapsed_counts);
            i += 1;
            let mut kept: Vec<String> = Vec::new();
            let mut elided: BTreeMap<usize, usize> = BTreeMap::new();
            while i < lines.len() && !lines[i].starts_with("# ") {
                let cur = lines[i];
                if let Some((raw_rel, num, body)) = parse_refs_code_line(cur) {
                    let canon_rel = resolve_prefix_alias(raw_rel, &prefixes);
                    let key_path = clause_base.join(&canon_rel);
                    let norm = body.trim();
                    if !is_definition_line(norm)
                        && let Some((prev_cl, prev_body)) =
                            seen_non_def.get(&(key_path.clone(), num))
                        && prev_body == norm
                    {
                        *elided.entry(*prev_cl).or_insert(0) += 1;
                    } else {
                        seen_non_def
                            .entry((key_path, num))
                            .or_insert_with(|| (clause_num, norm.to_owned()));
                        kept.push(cur.to_owned());
                    }
                } else {
                    kept.push(cur.to_owned());
                }
                i += 1;
            }
            if !elided.is_empty() {
                let summary = format_clause_refs(&elided, 1);
                if kept.is_empty() {
                    out.push(format!("# refs: ({summary})"));
                } else {
                    out.push("# refs:".to_owned());
                    out.extend(kept);
                    out.push(format!("# ({summary})"));
                }
            } else {
                out.push("# refs:".to_owned());
                out.extend(kept);
            }
            continue;
        }

        if let Some((raw_rel, is_def)) = parse_grep_file_header(line) {
            let canon_rel = resolve_prefix_alias(raw_rel, &prefixes);
            let key_path = clause_base.join(&canon_rel);
            i += 1;
            let body_start = i;
            while i < lines.len()
                && (split_agent_line(lines[i]).is_some() || lines[i] == "# redacted-secret")
            {
                i += 1;
            }
            let block = &lines[body_start..i];
            let has_redacted = block.contains(&"# redacted-secret");
            if is_def || has_redacted {
                flush_collapsed_files(&mut out, &mut collapsed_files, &mut collapsed_counts);
                out.push(line.to_owned());
                for &bl in block {
                    if let Some((num, _, body)) = split_agent_line(bl) {
                        seen_non_def
                            .entry((key_path.clone(), num))
                            .or_insert_with(|| (clause_num, body.trim().to_owned()));
                    }
                    out.push(bl.to_owned());
                }
            } else {
                let mut kept: Vec<String> = Vec::with_capacity(block.len());
                let mut elided: BTreeMap<usize, usize> = BTreeMap::new();
                for &bl in block {
                    if let Some((num, _, body)) = split_agent_line(bl) {
                        let norm = body.trim();
                        if !is_definition_line(norm)
                            && let Some((prev_cl, prev_body)) =
                                seen_non_def.get(&(key_path.clone(), num))
                            && prev_body == norm
                        {
                            *elided.entry(*prev_cl).or_insert(0) += 1;
                            continue;
                        }
                        seen_non_def
                            .entry((key_path.clone(), num))
                            .or_insert_with(|| (clause_num, norm.to_owned()));
                    }
                    kept.push(bl.to_owned());
                }
                if elided.is_empty() {
                    flush_collapsed_files(&mut out, &mut collapsed_files, &mut collapsed_counts);
                    out.push(line.to_owned());
                    out.extend(kept);
                } else if kept.is_empty() {
                    collapsed_files.push(canon_rel);
                    for (cl, cnt) in elided {
                        *collapsed_counts.entry(cl).or_insert(0) += cnt;
                    }
                } else {
                    flush_collapsed_files(&mut out, &mut collapsed_files, &mut collapsed_counts);
                    let summary = format_clause_refs(&elided, 1);
                    out.push(line.to_owned());
                    out.extend(kept);
                    out.push(format!("# ({summary})"));
                }
            }
            continue;
        }

        flush_collapsed_files(&mut out, &mut collapsed_files, &mut collapsed_counts);
        out.push(line.to_owned());
        i += 1;
    }
    flush_collapsed_files(&mut out, &mut collapsed_files, &mut collapsed_counts);

    if let Some(p_idx) = p_line_idx {
        let alias_used = out.iter().enumerate().any(|(idx, l)| {
            idx != p_idx
                && prefixes
                    .keys()
                    .any(|alias| l.contains(&format!("{alias}/")))
        });
        if !alias_used {
            out.remove(p_idx);
        }
    }
    out
}

fn emit_merged_clauses(
    executed: &[ExecutedClause],
    out: &mut impl Write,
) -> Result<(), (i32, String)> {
    let total_clauses = executed.len();
    if let Some(plan) = try_hoist_plan(executed) {
        let mut head = format!("# compound {} clauses={total_clauses}", plan.base_tok);
        if let Some(ref sc) = plan.scanned_tok {
            head.push(' ');
            head.push_str(sc);
        }
        if plan.exact {
            head.push_str(" exact");
        }
        if plan.hid0 {
            head.push_str(" hid=0");
        }
        if let Some(ref ht) = plan.hidden_tok {
            head.push(' ');
            head.push_str(ht);
        }
        writeln!(out, "{head}").map_err(|e| (1, e.to_string()))?;
        let mut seen_non_def: HashMap<(PathBuf, u64), (usize, String)> = HashMap::new();
        let mut open_toon_batch = true;

        for (idx, cl) in executed.iter().enumerate() {
            if cl.buf.is_empty() {
                continue;
            }
            if plan.hoisted_indices.contains(&idx)
                && let Some(ref stripped) = cl.stripped_toon
            {
                let lines: Vec<&str> = stripped.lines().collect();
                let first_toks = split_toon_header_tokens(lines[0]);
                let clause_base = first_toks
                    .iter()
                    .find(|t| t.starts_with("base="))
                    .map(|t| parse_base_path_from_token(t))
                    .unwrap_or_else(|| parse_base_path_from_token(&plan.base_tok));
                let rem: Vec<String> = first_toks
                    .into_iter()
                    .filter(|t| {
                        t != &plan.base_tok
                            && plan.scanned_tok.as_deref() != Some(t.as_str())
                            && plan.hidden_tok.as_deref() != Some(t.as_str())
                            && !(plan.exact && t == "exact")
                            && !(plan.hid0 && t == "hid=0")
                    })
                    .collect();
                let mut hdr = format!("## {}/{total_clauses} {}", idx + 1, cl.label);
                if let Some(ref pat) = cl.pattern_tag {
                    hdr.push(' ');
                    hdr.push_str(pat);
                }
                if !rem.is_empty() {
                    hdr.push(' ');
                    hdr.push_str(&rem.join(" "));
                }
                writeln!(out, "{hdr}").map_err(|e| (cl.err_code, e.to_string()))?;
                let body =
                    dedup_hoisted_grep_body(idx + 1, &clause_base, &lines[1..], &mut seen_non_def);
                for bl in body {
                    writeln!(out, "{bl}").map_err(|e| (cl.err_code, e.to_string()))?;
                }
                open_toon_batch = true;
            } else if let Some(ref stripped) = cl.stripped_toon {
                writeln!(out, "## {}/{total_clauses} {}", idx + 1, cl.label)
                    .map_err(|e| (cl.err_code, e.to_string()))?;
                out.write_all(stripped.as_bytes())
                    .map_err(|e| (cl.err_code, e.to_string()))?;
                open_toon_batch = true;
            } else {
                if open_toon_batch {
                    out.write_all(b"# end\n")
                        .map_err(|e| (cl.err_code, e.to_string()))?;
                    open_toon_batch = false;
                }
                out.write_all(&cl.buf)
                    .map_err(|e| (cl.err_code, e.to_string()))?;
            }
        }
        if open_toon_batch {
            out.write_all(b"# end\n").map_err(|e| (1, e.to_string()))?;
        }
        return Ok(());
    }

    let mut open_toon_batch = false;
    for (idx, cl) in executed.iter().enumerate() {
        if cl.buf.is_empty() {
            continue;
        }
        if let Some(ref stripped) = cl.stripped_toon {
            if idx > 0 {
                writeln!(out, "## {}/{total_clauses} {}", idx + 1, cl.label)
                    .map_err(|e| (cl.err_code, e.to_string()))?;
            }
            out.write_all(stripped.as_bytes())
                .map_err(|e| (cl.err_code, e.to_string()))?;
            open_toon_batch = true;
        } else {
            if open_toon_batch {
                out.write_all(b"# end\n")
                    .map_err(|e| (cl.err_code, e.to_string()))?;
                open_toon_batch = false;
            }
            out.write_all(&cl.buf)
                .map_err(|e| (cl.err_code, e.to_string()))?;
        }
    }
    if open_toon_batch {
        out.write_all(b"# end\n").map_err(|e| (1, e.to_string()))?;
    }
    Ok(())
}

fn clause_label(args: &[String]) -> String {
    let body = skip_leading_output_flags(args);
    let raw = body.first().map(String::as_str).unwrap_or("");
    if raw == "-G" {
        return "g".to_owned();
    }
    let norm = raw.strip_prefix("--").unwrap_or(raw);
    match norm {
        "grep" | "g" => "g".to_owned(),
        "du" | "sizes" => "sizes".to_owned(),
        "FILE" | "file" | "read" => "slice".to_owned(),
        "diag" => "trace".to_owned(),
        "diff-blast" => "impact".to_owned(),
        "context" => "brief".to_owned(),
        head if SUBCOMMAND_HEADS.contains(&head) || matches!(head, "setup" | "doctor") => {
            head.to_owned()
        }
        _ if body
            .iter()
            .any(|a| matches!(a.as_str(), "sizes" | "--sizes" | "--du")) =>
        {
            "sizes".to_owned()
        }
        _ => "find".to_owned(),
    }
}

/// Detects a TOON-framed clause output (`# ...` containing `# end`) and strips all intermediate
/// `# end` lines so a multi-clause `+` batch emits one shared `# end` footer.
fn strip_toon_end_lines(buf: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(buf).ok()?;
    if !(text.starts_with("# ") || text.starts_with("#\n") || text.starts_with("## ")) {
        return None;
    }
    let mut saw_end = false;
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        if line == "# end" {
            saw_end = true;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    saw_end.then_some(out)
}

#[cfg(test)]
fn parse_clause(args: &[String]) -> Result<crate::CommandMode, String> {
    parse_clause_at(args, Path::new("."))
}

fn parse_clause_at(args: &[String], cwd: &Path) -> Result<crate::CommandMode, String> {
    let Some(first) = args.first().map(String::as_str) else {
        return crate::parse_args_at(args, cwd);
    };
    if matches!(first, "find" | "--find") {
        return Ok(match crate::parse_search_opts_at(&args[1..], false, cwd)? {
            None => crate::CommandMode::Help,
            Some(opts) => crate::CommandMode::Find(opts),
        });
    }
    let mapped = match first {
        "g" | "grep" | "--g" => Some("--grep"),
        "sizes" | "du" => Some("--sizes"),
        "recent" => Some("--recent"),
        "files" => Some("--files"),
        "status" | "info" => Some("--status"),
        "roots" => Some("--roots"),
        "root" => Some("--root"),
        "map" => Some("--map"),
        "blast" => Some("--blast"),
        "patch" => Some("--patch"),
        "pack" => Some("--pack"),
        "slice" | "FILE" | "file" | "read" => Some("--slice"),
        "dedup" => Some("--dedup"),
        "savings" => Some("--savings"),
        "trace" | "diag" => Some("--trace"),
        "impact" | "diff-blast" => Some("--impact"),
        "run" => Some("--run"),
        "brief" | "context" => Some("--brief"),
        "rename" => Some("--rename"),
        "revert" => Some("--revert"),
        "setup" => Some("--setup"),
        "doctor" => Some("--doctor"),
        _ => None,
    };
    if let Some(flag_head) = mapped {
        let mut rewritten = Vec::with_capacity(args.len());
        rewritten.push(flag_head.to_owned());
        rewritten.extend_from_slice(&args[1..]);
        return crate::parse_args_at(&rewritten, cwd);
    }
    crate::parse_args_at(args, cwd)
}

/// Whether `-c` agent output should omit the per-file `f` array and keep only exact scope totals.
pub fn should_collapse_count(o: &GrepOpts, reply: &Value, scope_count: usize) -> bool {
    if disabled() || !o.agent || o.json || o.invert || o.full_counts || o.output != Output::Count {
        return false;
    }
    if scope_count >= 2 {
        return true;
    }
    if o.limit.is_some() {
        return false;
    }
    let total_files = reply["total_matching_files"]
        .as_u64()
        .or_else(|| reply["total_files"].as_u64())
        .unwrap_or(0);
    total_files > COUNT_COLLAPSE_FILE_THRESHOLD
}

/// Collapses `-c` per-file `f` tuples into a compact scope-total record (`f_omitted: true`).
///
/// Clears display-only `trunc` / `next_offset` when the full pre-cap scan completed so `>25`-file
/// count summaries retain epistemic `exact: true`.
pub fn collapse_count_reply(reply: &mut Value) {
    collapse_count_reply_in_scope(reply, None);
}

fn extract_ext_bucket(rel: &str) -> String {
    let file_name = rel.rsplit(['/', '\\']).next().unwrap_or(rel);
    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::trim)
        .filter(|e| !e.is_empty());
    match ext {
        Some(raw)
            if raw.len() <= 12
                && raw
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') =>
        {
            raw.to_ascii_lowercase()
        }
        Some(_) => "other".to_owned(),
        None => "noext".to_owned(),
    }
}

/// Computes a compact top-3 matched file-extension histogram (`rs:17`, `rs:12,ts:3,py:2`, or
/// `rs:10,ts:4,py:2,other:2`) before `f` is dropped on `-c` collapse.
///
/// Emits `None` unless `total_files > COUNT_EXTS_MIN_FILES` (`5`) and `f` holds every matching
/// file (`files.len() as u64 == total_files`), guaranteeing exact conserved sums.
fn compute_count_exts_histogram(files: &[Value], total_files: u64) -> Option<String> {
    if total_files <= COUNT_EXTS_MIN_FILES || (files.len() as u64) != total_files {
        return None;
    }
    let mut counts: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let mut counted = 0u64;
    for entry in files {
        let rel = entry.as_str().or_else(|| {
            entry
                .as_array()
                .and_then(|a| a.first())
                .and_then(Value::as_str)
        })?;
        *counts.entry(extract_ext_bucket(rel)).or_insert(0) += 1;
        counted += 1;
    }
    if counted != total_files || counts.is_empty() {
        return None;
    }
    let mut ranked: Vec<(String, u64)> = counts.into_iter().collect();
    ranked
        .sort_by(|(a_ext, a_cnt), (b_ext, b_cnt)| b_cnt.cmp(a_cnt).then_with(|| a_ext.cmp(b_ext)));
    if ranked.len() <= COUNT_EXTS_TOP_K {
        return Some(
            ranked
                .into_iter()
                .map(|(ext, cnt)| format!("{ext}:{cnt}"))
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    let mut top: Vec<(String, u64)> = ranked[..COUNT_EXTS_TOP_K].to_vec();
    let tail_sum: u64 = ranked[COUNT_EXTS_TOP_K..].iter().map(|(_, c)| *c).sum();
    if tail_sum > 0 {
        if let Some((_, existing)) = top.iter_mut().find(|(ext, _)| ext == "other") {
            *existing += tail_sum;
        } else {
            top.push(("other".to_owned(), tail_sum));
        }
    }
    Some(
        top.into_iter()
            .map(|(ext, cnt)| format!("{ext}:{cnt}"))
            .collect::<Vec<_>>()
            .join(","),
    )
}

fn collapse_count_reply_in_scope(reply: &mut Value, scope: Option<&Path>) {
    let Some(obj) = reply.as_object_mut() else {
        return;
    };
    let scan_complete = obj
        .get(crate::epistemic_cert::INTERNAL_ACCT_KEY)
        .and_then(|a| a.get("scan_complete"))
        .and_then(Value::as_bool)
        .or_else(|| obj.get("scan_complete").and_then(Value::as_bool))
        .unwrap_or(true);
    let total_files = obj
        .get("total_matching_files")
        .and_then(Value::as_u64)
        .or_else(|| obj.get("total_files").and_then(Value::as_u64))
        .unwrap_or(0);
    let exts_hist = obj
        .get("f")
        .and_then(Value::as_array)
        .and_then(|files| compute_count_exts_histogram(files, total_files));
    let had_files = obj.remove("f").is_some();
    obj.remove("hm");
    if obj.contains_key("s") {
        obj.remove("b");
    } else if let Some(sc) = scope {
        // Pin `b` back to the true searched directory rather than the LCA of deleted `f` paths
        // so single-scope `-c` never falsely appears narrowed to a child subdir.
        obj.insert(
            "b".into(),
            crate::format::agent_clean(&sc.to_string_lossy()).into(),
        );
    }
    if scan_complete {
        obj.remove("trunc");
        obj.remove("truncated");
        obj.remove("next_offset");
    }
    if had_files && total_files > 0 {
        obj.insert("f_omitted".into(), true.into());
        if let Some(exts) = exts_hist {
            obj.insert("exts".into(), exts.into());
        }
    }
}

fn is_hidden_under_scope(full: &Path, scope: &Path) -> bool {
    match full.strip_prefix(scope) {
        Ok(rel) if !rel.as_os_str().is_empty() => crate::path_contains_dot_component(rel),
        _ => full
            .file_name()
            .is_some_and(|n| n.as_encoded_bytes().first() == Some(&b'.')),
    }
}

fn is_secret_path(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|n| crate::tier0::is_secret_file(&n.to_string_lossy()))
}

/// On `hyp g -.` in agent mode, partitions matched relative paths into disjoint `vis_files`,
/// `hid_files`, and `redacted_files` arrays so one call answers visible + hidden + redaction
/// audits without leaking any secret content.
pub fn partition_hidden_visibility(reply: &mut Value, scope: &Path) {
    let Some(obj) = reply.as_object_mut() else {
        return;
    };
    let Some(files) = obj.get("f").and_then(Value::as_array) else {
        return;
    };
    if files.is_empty() {
        return;
    }
    let base = obj
        .get("b")
        .and_then(Value::as_str)
        .map(|b| client::strip_verbatim_prefix(PathBuf::from(b)))
        .unwrap_or_default();

    let mut vis_files: Vec<Value> = Vec::new();
    let mut hid_files: Vec<Value> = Vec::new();
    let mut redacted_files: Vec<Value> = Vec::new();

    for entry in files {
        let (rel, has_redacted_line) = if let Some(s) = entry.as_str() {
            (s, false)
        } else if let Some(parts) = entry.as_array()
            && let Some(s) = parts.first().and_then(Value::as_str)
        {
            let red = parts.get(2).and_then(Value::as_array).is_some_and(|lines| {
                lines
                    .iter()
                    .any(|l| l.as_str() == Some(crate::tier0::REDACTED))
            });
            (s, red)
        } else {
            continue;
        };

        let full = if base.as_os_str().is_empty() {
            PathBuf::from(rel)
        } else {
            base.join(rel)
        };
        if has_redacted_line || is_secret_path(&full) {
            redacted_files.push(Value::from(rel));
            if is_hidden_under_scope(&full, scope) {
                hid_files.push(Value::from(rel));
            }
        } else if is_hidden_under_scope(&full, scope) {
            hid_files.push(Value::from(rel));
        } else {
            vis_files.push(Value::from(rel));
        }
    }

    obj.insert("vis_files".into(), Value::Array(vis_files));
    obj.insert("hid_files".into(), Value::Array(hid_files));
    obj.insert("redacted_files".into(), Value::Array(redacted_files));
}

/// Applies `EXP-W18-1` agent-mode transforms to a grep reply (`-c` collapse or `-.` partition).
pub fn apply_grep_agent_transforms(
    o: &GrepOpts,
    scope: &Path,
    scope_count: usize,
    reply: &mut Value,
) {
    if disabled() || !o.agent {
        return;
    }
    if should_collapse_count(o, reply, scope_count) {
        collapse_count_reply_in_scope(reply, Some(scope));
    } else if o.hidden {
        partition_hidden_visibility(reply, scope);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grep::parse_grep_args;
    use serde_json::json;

    fn argv(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn splits_valid_compound_clauses_and_protects_literal_plus() {
        let plan = detect_compound(&argv(&[
            "g", "-c", "PAT", "d1", "d2", "+", "sizes", "d1", "d2",
        ]))
        .unwrap()
        .expect("compound");
        assert_eq!(
            plan,
            CompoundPlan::Clauses {
                clauses: vec![
                    argv(&["g", "-c", "PAT", "d1", "d2"]),
                    argv(&["sizes", "d1", "d2"]),
                ],
                global_human: false,
                global_toon: false,
            }
        );

        let q_plan = detect_compound(&argv(&[
            "q", "g", "-c", "PAT", "d1", "+", "sizes", "d1", "+", "recent", "--since", "5m",
        ]))
        .unwrap()
        .expect("q compound");
        assert_eq!(
            q_plan,
            CompoundPlan::Clauses {
                clauses: vec![
                    argv(&["g", "-c", "PAT", "d1"]),
                    argv(&["sizes", "d1"]),
                    argv(&["recent", "--since", "5m"]),
                ],
                global_human: false,
                global_toon: false,
            }
        );

        let quoted = detect_compound(&argv(&["q", "g -c 'foo bar' d1", "sizes d1"]))
            .unwrap()
            .expect("quoted q");
        assert_eq!(
            quoted,
            CompoundPlan::Clauses {
                clauses: vec![argv(&["g", "-c", "foo bar", "d1"]), argv(&["sizes", "d1"])],
                global_human: false,
                global_toon: false,
            }
        );

        // Literal `+` as a grep pattern or after `--` or after a value flag must NEVER split.
        for no_split in [
            &["g", "+", "src"][..],
            &["g", "+", "sizes"],
            &["g", "-i", "+", "sizes"],
            &["g", "-e", "+", "sizes"],
            &["g", "--", "+", "sizes"],
            &["g", "foo", "+", "not_a_subcommand"],
            &["foo", "+", "sizes"],
        ] {
            assert_eq!(
                detect_compound(&argv(no_split)).unwrap(),
                None,
                "{no_split:?}"
            );
        }

        // Over MAX_CLAUSES returns an error.
        let mut too_many = Vec::new();
        for idx in 0..=MAX_CLAUSES {
            if idx > 0 {
                too_many.push("+".to_owned());
            }
            too_many.push("sizes".to_owned());
        }
        assert!(detect_compound(&too_many).is_err());
    }

    #[test]
    fn collapses_count_when_multi_scope_or_over_eight_files() {
        let mut o_multi = parse_grep_args(&argv(&["-a", "-c", "PAT"]))
            .unwrap()
            .unwrap();
        let mut r_multi = json!({
            "b": "/r/d1",
            "s": "/r/d1",
            "m": 3,
            "total_matching_files": 2,
            "f": [["a.rs", 2], ["b.rs", 1]],
            "us": 10
        });
        assert!(should_collapse_count(&o_multi, &r_multi, 2));
        collapse_count_reply(&mut r_multi);
        assert!(r_multi.get("f").is_none());
        assert!(r_multi.get("b").is_none());
        assert_eq!(r_multi["f_omitted"], true);
        assert_eq!(r_multi["m"], 3);
        assert_eq!(r_multi["total_matching_files"], 2);

        // --full-counts opts out.
        o_multi.full_counts = true;
        assert!(!should_collapse_count(&o_multi, &r_multi, 2));

        // Single scope: <= 8 files kept, > 8 collapsed unless -N is explicitly set.
        let o_single = parse_grep_args(&argv(&["-a", "-c", "PAT"]))
            .unwrap()
            .unwrap();
        let r8 = json!({"b": "/r", "m": 8, "total_matching_files": 8, "f": []});
        let r9 = json!({"b": "/r", "m": 9, "total_matching_files": 9, "f": []});
        assert!(!should_collapse_count(&o_single, &r8, 1));
        assert!(should_collapse_count(&o_single, &r9, 1));
        let o_limit = parse_grep_args(&argv(&["-a", "-c", "-N", "50", "PAT"]))
            .unwrap()
            .unwrap();
        assert!(!should_collapse_count(&o_limit, &r9, 1));
    }

    #[test]
    fn partitions_visible_hidden_and_redacted_files_under_scope() {
        let scope = Path::new("/repo");
        let mut reply = json!({
            "b": "/repo",
            "m": 3,
            "total_matching_files": 3,
            "f": [
                ["crates/auth/src/gate.rs", 1, ["4:AUTH_BYPASS_DEBUG_FLAG"]],
                [".config/staging.toml", 1, ["2:LEGACY_TLS10_FALLBACK = true"]],
                [".env", 1, ["<redacted-secret-file>"]]
            ]
        });
        partition_hidden_visibility(&mut reply, scope);
        assert_eq!(reply["vis_files"], json!(["crates/auth/src/gate.rs"]));
        assert_eq!(reply["hid_files"], json!([".config/staging.toml", ".env"]));
        assert_eq!(reply["redacted_files"], json!([".env"]));

        // Even when deepest common base `b` narrows into `.config`, hidden classification holds.
        let mut deep = json!({
            "b": "/repo/.config",
            "m": 1,
            "total_matching_files": 1,
            "f": [["staging.toml", 1, ["2:LEGACY_TLS10_FALLBACK = true"]]]
        });
        partition_hidden_visibility(&mut deep, scope);
        assert_eq!(deep["vis_files"], json!([]));
        assert_eq!(deep["hid_files"], json!(["staging.toml"]));
        assert_eq!(deep["redacted_files"], json!([]));
    }

    #[test]
    fn compound_splits_patch_clauses_and_tracks_sizes_explicit_paths() {
        let plan = detect_compound(&argv(&[
            "g",
            "-c",
            "PAT",
            "d1",
            "+",
            "sizes",
            "+",
            "patch",
            "src/a.rs",
            "1-2",
            "--content",
            "x",
        ]))
        .unwrap()
        .expect("compound plan");
        let CompoundPlan::Clauses { clauses, .. } = plan else {
            panic!("expected Clauses");
        };
        assert_eq!(clauses.len(), 3);
        let crate::CommandMode::Sizes { explicit_paths, .. } = parse_clause(&clauses[1]).unwrap()
        else {
            panic!("expected Sizes clause");
        };
        assert!(!explicit_paths);
    }

    #[test]
    fn collapse_count_computes_exact_top3_exts_histogram_above_five_files() {
        // 17 `.rs` files -> exact `rs:17` and scope-pinned `b`.
        let rs_17: Vec<Value> = (0..17)
            .map(|i| json!([format!("u_{i:02}.rs"), 1]))
            .collect();
        let mut r17 = json!({
            "b": "/repo/crates/storage/src/mod_000",
            "m": 17,
            "total_matching_files": 17,
            "f": rs_17
        });
        collapse_count_reply_in_scope(&mut r17, Some(Path::new("/repo/crates/storage")));
        assert_eq!(r17["b"], "/repo/crates/storage");
        assert_eq!(r17["exts"], "rs:17");
        assert_eq!(r17["f_omitted"], true);
        assert!(r17.get("f").is_none());

        // <= 5 files (e.g. multi-scope 5-file branch) omits `exts`.
        let rs_5: Vec<Value> = (0..5).map(|i| json!([format!("u_{i}.rs"), 1])).collect();
        let mut r5 = json!({
            "b": "/repo/d1",
            "s": "/repo/d1",
            "m": 5,
            "total_matching_files": 5,
            "f": rs_5
        });
        collapse_count_reply_in_scope(&mut r5, Some(Path::new("/repo/d1")));
        assert!(r5.get("exts").is_none());

        // > 3 distinct extensions: top 3 + `other` conserving total_files (6+3+1+2 == 12).
        let mixed = vec![
            json!(["a1.rs", 1]),
            json!(["a2.RS", 1]),
            json!(["a3.rs", 1]),
            json!(["a4.rs", 1]),
            json!(["a5.rs", 1]),
            json!(["a6.rs", 1]),
            json!(["b1.ts", 1]),
            json!(["b2.ts", 1]),
            json!(["b3.ts", 1]),
            json!(["Makefile", 1]),
            json!(["c1.py", 1]),
            json!(["d1.toml", 1]),
        ];
        let mut rmixed = json!({
            "b": "/repo/app",
            "m": 12,
            "total_matching_files": 12,
            "f": mixed
        });
        collapse_count_reply_in_scope(&mut rmixed, Some(Path::new("/repo/app")));
        assert_eq!(rmixed["exts"], "rs:6,ts:3,noext:1,other:2");

        // Partial `f` sample (`25 < 28`) omits `exts` instead of printing contradictory counts.
        let partial: Vec<Value> = (0..25)
            .map(|i| json!([format!("u_{i:02}.rs"), 1]))
            .collect();
        let mut r28 = json!({
            "b": "/repo/audit",
            "m": 28,
            "total_matching_files": 28,
            "f": partial
        });
        collapse_count_reply_in_scope(&mut r28, Some(Path::new("/repo/audit")));
        assert!(r28.get("exts").is_none());
    }
}
