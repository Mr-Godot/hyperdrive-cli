//! `hyp patch <FILE> <L1-L2[@HASH]>` (`EXP-W19-R3`):
//! Hash-verified surgical line-range editing without repeating old file contents (`-46%` output
//! tokens), strict `.env*`/secret read+write guard, and automatic `<2 ms` caller signature/arity
//! change check via the shared `HelperClient` socket (with Tier 0 fallback).

use crate::client;
use crate::format;
use crate::grep::{GrepOpts, Output, ScopeOutcome, helper_scope};
use crate::slice::{ARTIFACT_DIRS, classify_sensitive_file};
use crate::tier0::{self, REDACTED, is_secret_file};
use crate::toon_sigil::sanitize_line;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_CALLER_HITS: u64 = 8;
const CALLER_PER_FILE: u64 = 3;
const CALLER_LINE_CAP: usize = 140;
const DECL_WINDOW_PAD: usize = 12;
const APPEND_EOF_SENTINEL: &str = "\0__HYP_PATCH_APPEND_EOF__\0";

pub const PATCH_HELP: &str = "\
{PROG} patch - CAS/hash-verified single or multi-file edit + --append + --verify

USAGE:
  {PROG} patch (<FILES...> --old <TEXT> --new <TEXT> [--all])+ [--append <TEXT>] [--verify '<CMD>'] [--rollback-on-fail]
  {PROG} patch <FILE> --append <TEXT> [--verify '<CMD>']
  ex: {PROG} patch src/a.rs --old 'old_line' --new 'new_line' --append '#[test] fn t() {}' --verify 'cargo test'
  {PROG} patch <FILE> <L1-L2[@HASH]> --content <TEXT> [--verify [<CMD>]] [--rollback-on-fail]
  {PROG} patch <FILE>:<L1-L2[@HASH]> --content <TEXT>
  {PROG} patch --spec <FILE|INLINE> [--verify [<CMD>]] [--rollback-on-fail] [-d DIR]
  printf '...' | {PROG} patch --apply [--verify [<CMD>]] [--rollback-on-fail]

FLAGS:
  -c, --content <TEXT>     replacement text for lines L1..=L2 (1-based inclusive; \"\" deletes)
  -f, --file <PATH>        explicit target file path (useful with repeatable --old/--new groups)
      --old, --find <TEXT> exact anchor substring for flagless-stdin single/multi-file CAS edit
      --new, --with <TEXT> replacement text paired with --old/--find
      --append <TEXT>      append TEXT cleanly at EOF (combinable with --old/--new and --verify)
      --all                replace every exact --old match in the current group's FILE list
      --spec <FILE|INLINE> JSON, TOON, or unified-diff multi-hunk CAS patch spec
      --apply              read JSON, TOON, or unified-diff multi-hunk CAS patch spec from stdin
      --verify, --test [<CMD>]  run bounded verify command (auto-detects if <CMD> omitted)
      --rollback-on-fail   atomically restore all pre-images if --verify fails
      --root, -d <DIR>     override project root for workspace guard & caller check
  -n, --dry-run            verify hash/CAS and preview warnings without modifying files
      --no-check           skip automatic caller signature/arity check
      --no-wait            do not wait for helper startup scan
  -a, --agent              agent output (TOON in agent env, JSON otherwise)
  -j, --json               JSON output
      --toon               force Column-0 TOON output
      --human              plain human text output
  -h, --help               this help

ENV:
  HYP_NO_PATCH_CHECK=1     disable automatic caller signature/arity checking
  HYP_VERIFY_TIMEOUT_MS    override --verify timeout in ms (default 60000)";

pub fn patch_help_text(prog: &str) -> String {
    PATCH_HELP.replace("{PROG}", prog)
}

pub fn print_patch_help(prog: &str) {
    println!("{}", patch_help_text(prog));
}

#[inline]
pub fn patch_check_disabled() -> bool {
    env::var_os("HYP_NO_PATCH_CHECK").is_some_and(|v| v == "1")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorGroup {
    pub files: Vec<String>,
    pub old: String,
    pub new: String,
    pub replace_all: bool,
}

#[derive(Debug, Clone)]
pub struct PatchOpts {
    pub raw_path: String,
    pub path: PathBuf,
    pub start_line: usize,
    pub end_line: usize,
    pub expected_hash: Option<String>,
    pub content: Option<String>,
    pub old: Option<String>,
    pub new_text: Option<String>,
    pub target_files: Vec<String>,
    pub replace_all: bool,
    pub anchor_groups: Vec<AnchorGroup>,
    pub spec: Option<String>,
    pub apply: bool,
    pub verify: Option<Option<String>>,
    pub rollback_on_fail: bool,
    pub root: Option<PathBuf>,
    pub dry_run: bool,
    pub no_check: bool,
    pub no_wait: bool,
    pub json: bool,
    pub agent: bool,
    pub auto_agent: bool,
    pub toon: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedSymbol {
    pub sym: String,
    pub kind: &'static str,
    pub reason: &'static str,
    pub old_arity: Option<usize>,
    pub new_arity: Option<usize>,
    pub renamed_to: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallerHit {
    pub canon: PathBuf,
    pub path: String,
    pub line: u64,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeclSig {
    name: String,
    kind: &'static str,
    start_line: usize,
    end_line: usize,
    arity: Option<usize>,
    sig_norm: String,
}

fn is_edit_stop_flag(s: &str) -> bool {
    let head = s.split_once('=').map_or(s, |(h, _)| h);
    matches!(
        head,
        "--rollback-on-fail"
            | "-n"
            | "--dry-run"
            | "--no-check"
            | "--no-wait"
            | "-j"
            | "--json"
            | "-a"
            | "--agent"
            | "--toon"
            | "--root"
            | "--scope"
            | "-d"
            | "--dir"
            | "--include-comments"
            | "--old"
            | "--find"
            | "--new"
            | "--with"
            | "--append"
            | "--append-eof"
            | "--all"
            | "--spec"
            | "--apply"
            | "-f"
            | "--file"
            | "-c"
            | "--content"
            | "--replace"
            | "--verify"
            | "--test"
            | "-h"
            | "--help"
            | "--"
    )
}

fn is_bare_interpreter(tok: &str) -> bool {
    let base = Path::new(tok)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(tok)
        .to_ascii_lowercase();
    let bin = base.strip_suffix(".exe").unwrap_or(&base);
    matches!(
        bin,
        "python"
            | "python3"
            | "sh"
            | "bash"
            | "zsh"
            | "dash"
            | "ash"
            | "uv"
            | "node"
            | "nodejs"
            | "ruby"
            | "perl"
            | "deno"
            | "bun"
    )
}

pub(crate) fn validate_verify_cmd(cmd: Option<&str>) -> Result<(), String> {
    let Some(raw) = cmd else {
        return Ok(());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.is_empty() {
        return Ok(());
    }
    if parts[0].split_once('=').is_some_and(|(k, _)| {
        !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }) {
        return Err(format!(
            "refusing leading env assignment '{}' in --verify command; pass the runner command directly",
            parts[0]
        ));
    }
    if parts.len() == 1 && is_bare_interpreter(parts[0]) {
        return Err(format!(
            "refusing bare interpreter '--verify {}' without a script or -c command (exits 0 on /dev/null)",
            parts[0]
        ));
    }
    Ok(())
}

pub(crate) fn consume_verify_cmd(
    args: &[String],
    idx: &mut usize,
    require_multi_ready: bool,
) -> Option<String> {
    let next = args.get(*idx + 1)?;
    if next.starts_with('-') || split_colon_target(next).is_some() {
        return None;
    }
    let after = args.get(*idx + 2).map(String::as_str);
    if after.is_some_and(|a| parse_range_spec(a).is_ok()) {
        return None;
    }
    if next.chars().any(char::is_whitespace) {
        *idx += 1;
        return Some(next.clone());
    }
    if require_multi_ready && after.is_some_and(|a| !is_edit_stop_flag(a)) {
        return None;
    }
    *idx += 1;
    let mut parts = vec![next.as_str()];
    while let Some(tok) = args.get(*idx + 1) {
        if is_bare_interpreter(parts[0])
            && tok == "-c"
            && let Some(script) = args.get(*idx + 2)
        {
            *idx += 2;
            parts.push(tok.as_str());
            parts.push(script.as_str());
            continue;
        }
        if is_edit_stop_flag(tok) {
            break;
        }
        *idx += 1;
        parts.push(tok.as_str());
    }
    if parts.len() == 1 {
        Some(parts[0].to_owned())
    } else {
        Some(
            parts
                .into_iter()
                .map(|p| {
                    if p.chars().any(char::is_whitespace) || p.contains(['\'', '"']) {
                        format!("'{}'", p.replace('\'', "'\\''"))
                    } else {
                        p.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join(" "),
        )
    }
}

pub(crate) fn clause_can_end_before_plus(body: &[String]) -> bool {
    let mut i = 1;
    while i < body.len() {
        let arg = body[i].as_str();
        if arg == "--" {
            return true;
        }
        if matches!(
            arg,
            "-c" | "--content"
                | "--replace"
                | "-f"
                | "--file"
                | "--old"
                | "--find"
                | "--new"
                | "--with"
                | "--append"
                | "--append-eof"
                | "--root"
                | "--scope"
                | "-d"
                | "--dir"
                | "--spec"
        ) {
            if i + 1 >= body.len() {
                return false;
            }
            i += 2;
            continue;
        }
        if matches!(arg, "--verify" | "--test") {
            let _ = consume_verify_cmd(body, &mut i, false);
            i += 1;
            continue;
        }
        i += 1;
    }
    true
}

/// Parses `[L]L1(-|..)[L]L2[@HASH]` or `[L]L1[@HASH]` into `(start_line, end_line, optional_hash)`.
/// Accepts `L4-L4`, `L4..L12`, `L4` identically to `4-4`, `4..12`, `4`; rejects `4,6` and `L1 > L2`.
pub fn parse_range_spec(raw: &str) -> Result<(usize, usize, Option<String>), String> {
    let (span_raw, hash_raw) = match raw.split_once('@') {
        Some((s, h)) => {
            let h = h.trim().to_ascii_lowercase();
            if !(4..=16).contains(&h.len()) || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "invalid @HASH '{h}' in '{raw}' (expected 4..=16 hex characters)"
                ));
            }
            (s, Some(h))
        }
        None => (raw, None),
    };
    if span_raw.contains(',') {
        return Err(format!(
            "invalid line range '{raw}' (use L1-L2 or L1..L2, not comma)"
        ));
    }
    let (start_s, end_s) = if let Some((a, b)) = span_raw.split_once("..") {
        (a, b)
    } else if let Some((a, b)) = span_raw.split_once('-') {
        (a, b)
    } else {
        (span_raw, span_raw)
    };
    let start: usize = start_s
        .strip_prefix(['L', 'l'])
        .unwrap_or(start_s)
        .parse()
        .map_err(|_| format!("invalid line range '{raw}' (expected L1-L2[@HASH])"))?;
    let end: usize = end_s
        .strip_prefix(['L', 'l'])
        .unwrap_or(end_s)
        .parse()
        .map_err(|_| format!("invalid line range '{raw}' (expected L1-L2[@HASH])"))?;
    if start == 0 || end < start {
        return Err(format!(
            "invalid line range '{raw}' (1-based inclusive L1..=L2 required)"
        ));
    }
    Ok((start, end, hash_raw))
}

fn split_colon_target(raw: &str) -> Option<(&str, &str)> {
    let (head, tail) = raw.rsplit_once(':')?;
    if head.is_empty() || (head.len() == 1 && head.as_bytes()[0].is_ascii_alphabetic()) {
        return None;
    }
    if parse_range_spec(tail).is_ok() {
        Some((head, tail))
    } else {
        None
    }
}

#[derive(Default)]
pub(crate) struct SharedEditFlags {
    pub root: Option<PathBuf>,
    pub verify: Option<Option<String>>,
    pub rollback_on_fail: bool,
    pub dry_run: bool,
    pub no_wait: bool,
    pub json: bool,
    pub agent: bool,
    pub toon: bool,
}

pub(crate) fn try_parse_shared_edit_flag(
    args: &[String],
    idx: &mut usize,
    pos_len: usize,
    st: &mut SharedEditFlags,
    cwd: &Path,
) -> Result<Option<bool>, String> {
    let a = &args[*idx];
    if let Some((flag, val)) = a.strip_prefix("--").and_then(|s| s.split_once('=')) {
        match flag {
            "root" | "scope" | "dir" => st.root = Some(crate::canonical_dir_at(cwd, val)?),
            "verify" | "test" => {
                let c = (!val.trim().is_empty()).then(|| val.to_owned());
                validate_verify_cmd(c.as_deref())?;
                st.verify = Some(c);
            }
            _ => return Ok(Some(false)),
        }
        return Ok(Some(true));
    }
    match a.as_str() {
        "-h" | "--help" => return Ok(None),
        "--rollback-on-fail" => st.rollback_on_fail = true,
        "-n" | "--dry-run" => st.dry_run = true,
        "--no-wait" => st.no_wait = true,
        "-j" | "--json" => st.json = true,
        "-a" | "--agent" => st.agent = true,
        "--toon" => {
            st.agent = true;
            st.toon = true;
        }
        "--root" | "--scope" | "-d" | "--dir" => {
            *idx += 1;
            let val = args
                .get(*idx)
                .ok_or_else(|| format!("missing value for {a}"))?;
            st.root = Some(crate::canonical_dir_at(cwd, val)?);
        }
        "--verify" | "--test" => {
            let cmd = consume_verify_cmd(args, idx, pos_len < 2);
            validate_verify_cmd(cmd.as_deref())?;
            st.verify = Some(cmd);
        }
        _ => return Ok(Some(false)),
    }
    Ok(Some(true))
}

pub fn parse_patch_args(args: &[String]) -> Result<Option<PatchOpts>, String> {
    parse_patch_args_at(args, Path::new("."))
}

pub fn parse_patch_args_at(args: &[String], cwd: &Path) -> Result<Option<PatchOpts>, String> {
    let mut content: Option<String> = None;
    let mut groups: Vec<AnchorGroup> = Vec::new();
    let mut cur_files: Vec<String> = Vec::new();
    let mut cur_old: Option<String> = None;
    let mut cur_new: Option<String> = None;
    let mut cur_all = false;
    let mut seen_anchor = false;
    let mut spec: Option<String> = None;
    let mut apply = false;
    let mut verify: Option<Option<String>> = None;
    let mut rollback_on_fail = false;
    let mut root: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut no_check = false;
    let mut no_wait = false;
    let mut json = false;
    let mut agent = false;
    let mut toon = false;
    let mut after_ddash = false;

    let flush_group = |groups: &mut Vec<AnchorGroup>,
                       files: &mut Vec<String>,
                       old_o: &mut Option<String>,
                       new_o: &mut Option<String>,
                       all_o: &mut bool|
     -> Result<(), String> {
        let Some(old_s) = old_o.take() else {
            return Err("missing --old <TEXT> (required with --new/--all)".into());
        };
        let Some(new_s) = new_o.take() else {
            return Err(format!("missing --new <TEXT> for --old '{old_s}'"));
        };
        if old_s.is_empty() {
            return Err("--old anchor cannot be empty".into());
        }
        let target_files = if files.is_empty() {
            groups
                .last()
                .map(|g| g.files.clone())
                .ok_or_else(|| "--old/--new requires at least one FILE path".to_owned())?
        } else {
            std::mem::take(files)
        };
        groups.push(AnchorGroup {
            files: target_files,
            old: old_s,
            new: new_s,
            replace_all: std::mem::take(all_o),
        });
        Ok(())
    };

    let push_file_tok = |val: String,
                         seen_anchor: bool,
                         groups: &mut Vec<AnchorGroup>,
                         files: &mut Vec<String>,
                         old_o: &mut Option<String>,
                         new_o: &mut Option<String>,
                         all_o: &mut bool|
     -> Result<(), String> {
        if seen_anchor
            && old_o.is_some()
            && new_o.is_some()
            && (!files.is_empty() || !groups.is_empty())
        {
            flush_group(groups, files, old_o, new_o, all_o)?;
        }
        files.push(val);
        Ok(())
    };

    let push_old_val = |val: String,
                        seen_anchor: &mut bool,
                        groups: &mut Vec<AnchorGroup>,
                        files: &mut Vec<String>,
                        old_o: &mut Option<String>,
                        new_o: &mut Option<String>,
                        all_o: &mut bool|
     -> Result<(), String> {
        *seen_anchor = true;
        if let Some(prev_old) = old_o.as_ref() {
            if new_o.is_none() {
                return Err(format!("missing --new <TEXT> for --old '{prev_old}'"));
            }
            flush_group(groups, files, old_o, new_o, all_o)?;
        }
        *old_o = Some(val);
        Ok(())
    };

    let push_new_val = |val: String,
                        seen_anchor: &mut bool,
                        groups: &mut Vec<AnchorGroup>,
                        files: &mut Vec<String>,
                        old_o: &mut Option<String>,
                        new_o: &mut Option<String>,
                        all_o: &mut bool|
     -> Result<(), String> {
        *seen_anchor = true;
        if new_o.is_some() {
            if old_o.is_none() {
                return Err("missing --old <TEXT> (required with --new/--all)".into());
            }
            flush_group(groups, files, old_o, new_o, all_o)?;
        }
        *new_o = Some(val);
        Ok(())
    };

    let push_append_val = |val: String,
                           seen_anchor: &mut bool,
                           groups: &mut Vec<AnchorGroup>,
                           files: &mut Vec<String>,
                           old_o: &mut Option<String>,
                           new_o: &mut Option<String>,
                           all_o: &mut bool|
     -> Result<(), String> {
        *seen_anchor = true;
        if old_o.is_some() || new_o.is_some() {
            flush_group(groups, files, old_o, new_o, all_o)?;
        }
        if val.is_empty() {
            return Err("--append text cannot be empty".into());
        }
        let target_files = if files.is_empty() {
            groups
                .last()
                .map(|g| g.files.clone())
                .ok_or_else(|| "--append requires at least one FILE path".to_owned())?
        } else {
            std::mem::take(files)
        };
        groups.push(AnchorGroup {
            files: target_files,
            old: APPEND_EOF_SENTINEL.to_owned(),
            new: val,
            replace_all: false,
        });
        Ok(())
    };

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if after_ddash {
            push_file_tok(
                arg.clone(),
                seen_anchor,
                &mut groups,
                &mut cur_files,
                &mut cur_old,
                &mut cur_new,
                &mut cur_all,
            )?;
            i += 1;
            continue;
        }
        if arg == "--" {
            after_ddash = true;
            i += 1;
            continue;
        }
        let next_val = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        if let Some((flag, val)) = arg.strip_prefix("--").and_then(|s| s.split_once('=')) {
            match flag {
                "content" | "replace" => content = Some(val.to_owned()),
                "file" => push_file_tok(
                    val.to_owned(),
                    seen_anchor,
                    &mut groups,
                    &mut cur_files,
                    &mut cur_old,
                    &mut cur_new,
                    &mut cur_all,
                )?,
                "old" | "find" => push_old_val(
                    val.to_owned(),
                    &mut seen_anchor,
                    &mut groups,
                    &mut cur_files,
                    &mut cur_old,
                    &mut cur_new,
                    &mut cur_all,
                )?,
                "new" | "with" => push_new_val(
                    val.to_owned(),
                    &mut seen_anchor,
                    &mut groups,
                    &mut cur_files,
                    &mut cur_old,
                    &mut cur_new,
                    &mut cur_all,
                )?,
                "append" | "append-eof" => push_append_val(
                    val.to_owned(),
                    &mut seen_anchor,
                    &mut groups,
                    &mut cur_files,
                    &mut cur_old,
                    &mut cur_new,
                    &mut cur_all,
                )?,
                "spec" => spec = Some(val.to_owned()),
                "verify" | "test" => {
                    let c = (!val.trim().is_empty()).then(|| val.to_owned());
                    validate_verify_cmd(c.as_deref())?;
                    verify = Some(c);
                }
                "root" | "scope" | "dir" => root = Some(crate::canonical_dir_at(cwd, val)?),
                other => {
                    return Err(format!(
                        "unknown patch flag: --{other} (see 'patch --help')"
                    ));
                }
            }
            i += 1;
            continue;
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "-c" | "--content" | "--replace" => content = Some(next_val(&mut i, arg)?),
            "-f" | "--file" => {
                let val = next_val(&mut i, arg)?;
                push_file_tok(
                    val,
                    seen_anchor,
                    &mut groups,
                    &mut cur_files,
                    &mut cur_old,
                    &mut cur_new,
                    &mut cur_all,
                )?;
            }
            "--old" | "--find" => {
                let val = next_val(&mut i, arg)?;
                push_old_val(
                    val,
                    &mut seen_anchor,
                    &mut groups,
                    &mut cur_files,
                    &mut cur_old,
                    &mut cur_new,
                    &mut cur_all,
                )?;
            }
            "--new" | "--with" => {
                let val = next_val(&mut i, arg)?;
                push_new_val(
                    val,
                    &mut seen_anchor,
                    &mut groups,
                    &mut cur_files,
                    &mut cur_old,
                    &mut cur_new,
                    &mut cur_all,
                )?;
            }
            "--append" | "--append-eof" => {
                let val = next_val(&mut i, arg)?;
                push_append_val(
                    val,
                    &mut seen_anchor,
                    &mut groups,
                    &mut cur_files,
                    &mut cur_old,
                    &mut cur_new,
                    &mut cur_all,
                )?;
            }
            "--all" => cur_all = true,
            "--spec" => spec = Some(next_val(&mut i, arg)?),
            "--apply" => apply = true,
            "--verify" | "--test" => {
                let cmd = consume_verify_cmd(args, &mut i, false);
                validate_verify_cmd(cmd.as_deref())?;
                verify = Some(cmd);
            }
            "--rollback-on-fail" => rollback_on_fail = true,
            "--root" | "--scope" | "-d" | "--dir" => {
                let val = next_val(&mut i, arg)?;
                root = Some(crate::canonical_dir_at(cwd, &val)?);
            }
            "-n" | "--dry-run" => dry_run = true,
            "--no-check" => no_check = true,
            "--no-wait" => no_wait = true,
            "-j" | "--json" => json = true,
            "-a" | "--agent" => agent = true,
            "--toon" => {
                agent = true;
                toon = true;
            }
            s if s.starts_with('-') && s.len() > 1 => {
                return Err(format!("unknown patch flag: {s} (see 'patch --help')"));
            }
            _ => push_file_tok(
                arg.clone(),
                seen_anchor,
                &mut groups,
                &mut cur_files,
                &mut cur_old,
                &mut cur_new,
                &mut cur_all,
            )?,
        }
        i += 1;
    }

    if seen_anchor || cur_all {
        if spec.is_some() || apply || content.is_some() {
            return Err("cannot combine --old/--new with --spec, --apply, or --content".into());
        }
        if cur_old.is_some() || cur_new.is_some() {
            flush_group(
                &mut groups,
                &mut cur_files,
                &mut cur_old,
                &mut cur_new,
                &mut cur_all,
            )?;
        } else if cur_all {
            if groups.len() == 1 && !groups[0].replace_all {
                groups[0].files.extend(std::mem::take(&mut cur_files));
                groups[0].replace_all = true;
            } else {
                return Err("missing --old <TEXT> (required with --new/--all)".into());
            }
        } else if !cur_files.is_empty() {
            if groups.len() == 1 {
                groups[0].files.extend(std::mem::take(&mut cur_files));
            } else if groups.len() >= 2 {
                return Err(format!(
                    "trailing FILE '{}' missing --old/--new",
                    cur_files[0]
                ));
            } else {
                return Err("--old/--new requires at least one FILE path".into());
            }
        }
        let resolved_root = match root {
            Some(r) => Some(r),
            None => Some(crate::canonical_dir_at(cwd, ".")?),
        };
        let first = groups[0].clone();
        return Ok(Some(PatchOpts {
            raw_path: String::new(),
            path: PathBuf::new(),
            start_line: 0,
            end_line: 0,
            expected_hash: None,
            content: None,
            old: Some(first.old),
            new_text: Some(first.new),
            target_files: first.files,
            replace_all: first.replace_all,
            anchor_groups: groups,
            spec: None,
            apply: false,
            verify,
            rollback_on_fail,
            root: resolved_root,
            dry_run,
            no_check,
            no_wait,
            json,
            agent,
            auto_agent: false,
            toon,
        }));
    }

    let pos = cur_files;
    let spec_mode = spec.is_some() || apply || (pos.is_empty() && verify.is_some());
    if spec_mode {
        if !pos.is_empty() || content.is_some() {
            return Err(
                "cannot combine --spec/--apply with positional FILE L1-L2 or --content".into(),
            );
        }
        let resolved_root = match root {
            Some(r) => Some(r),
            None => Some(crate::canonical_dir_at(cwd, ".")?),
        };
        return Ok(Some(PatchOpts {
            raw_path: String::new(),
            path: PathBuf::new(),
            start_line: 0,
            end_line: 0,
            expected_hash: None,
            content: None,
            old: None,
            new_text: None,
            target_files: Vec::new(),
            replace_all: false,
            anchor_groups: Vec::new(),
            spec,
            apply,
            verify,
            rollback_on_fail,
            root: resolved_root,
            dry_run,
            no_check,
            no_wait,
            json,
            agent,
            auto_agent: false,
            toon,
        }));
    }

    let (raw_path, start_line, end_line, expected_hash) = match pos.len() {
        0 => return Err("missing FILE and L1-L2[@HASH] (see 'patch --help')".into()),
        1 => {
            if let Some((file, spec)) = split_colon_target(&pos[0]) {
                let (s, e, h) = parse_range_spec(spec)?;
                (file.to_owned(), s, e, h)
            } else {
                return Err("missing line range L1-L2[@HASH] (see 'patch --help')".into());
            }
        }
        2 => {
            let (s, e, h) = parse_range_spec(&pos[1])?;
            (pos[0].clone(), s, e, h)
        }
        _ => {
            return Err(format!(
                "unexpected argument '{}' (expected: patch FILE L1-L2[@HASH])",
                pos[2]
            ));
        }
    };

    Ok(Some(PatchOpts {
        path: crate::resolve_at(cwd, &raw_path),
        raw_path,
        start_line,
        end_line,
        expected_hash,
        content,
        old: None,
        new_text: None,
        target_files: Vec::new(),
        replace_all: false,
        anchor_groups: Vec::new(),
        spec: None,
        apply: false,
        verify,
        rollback_on_fail,
        root,
        dry_run,
        no_check,
        no_wait,
        json,
        agent,
        auto_agent: false,
        toon,
    }))
}

/// Deterministic 8-hex-char FNV-1a hash of exact slice lines (`L1..=L2`, LF-normalized).
pub fn range_hash(lines: &[String]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            h ^= b'\n' as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for &b in line.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    let folded = ((h ^ (h >> 32)) as u32).max(1);
    format!("{folded:08x}")
}

/// Refuses secret/credential paths (`.env`, `.env.*`, keys, `*secret*`, `.ssh`, `.gnupg`, `.aws`)
/// before opening or writing any bytes.
pub fn is_forbidden_secret_path(path: &Path) -> bool {
    if path
        .file_name()
        .is_some_and(|n| is_secret_file(&n.to_string_lossy()))
    {
        return true;
    }
    path.components().any(|c| match c {
        Component::Normal(seg) => {
            let low = seg.to_string_lossy().to_ascii_lowercase();
            matches!(low.as_str(), ".ssh" | ".gnupg" | ".aws")
        }
        _ => false,
    })
}

pub(crate) fn split_file_lines(raw: &str) -> (Vec<String>, &'static str, bool) {
    let eol = if raw.contains("\r\n") { "\r\n" } else { "\n" };
    let trailing_nl = raw.ends_with('\n');
    let lines = raw
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l).to_owned())
        .collect();
    (lines, eol, trailing_nl)
}

fn split_replacement_lines(raw: &str) -> Vec<String> {
    if raw.is_empty() {
        return Vec::new();
    }
    let trimmed = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw);
    trimmed
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l).to_owned())
        .collect()
}

fn render_joined(lines: &[String], eol: &str, trailing_nl: bool) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let mut out = lines.join(eol);
    if trailing_nl {
        out.push_str(eol);
    }
    out
}

fn strip_line_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut esc = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if esc {
            esc = false;
            i += 1;
            continue;
        }
        if (in_sq || in_dq) && b == b'\\' {
            esc = true;
            i += 1;
            continue;
        }
        if b == b'"' && !in_sq {
            in_dq = !in_dq;
        } else if b == b'\'' && !in_dq {
            in_sq = !in_sq;
        } else if !in_sq && !in_dq {
            if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                return &raw[..i];
            }
            if b == b'#' && !raw[i..].starts_with("#[") && !raw[i..].starts_with("#!") {
                return &raw[..i];
            }
        }
        i += 1;
    }
    raw
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn find_kw_pos(line: &str, kw: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let kw_bytes = kw.as_bytes();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut esc = false;
    let mut i = 0;
    while i + kw_bytes.len() <= bytes.len() {
        let b = bytes[i];
        if esc {
            esc = false;
            i += 1;
            continue;
        }
        if (in_sq || in_dq) && b == b'\\' {
            esc = true;
            i += 1;
            continue;
        }
        if b == b'"' && !in_sq {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if b == b'\'' && !in_dq {
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if !in_sq && !in_dq && bytes[i..].starts_with(kw_bytes) {
            let left_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let right_pos = i + kw_bytes.len();
            let right_ok = bytes
                .get(right_pos)
                .is_some_and(|next| next.is_ascii_whitespace());
            if left_ok && right_ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn parse_ident_at(s: &str, mut idx: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if idx >= bytes.len() || !is_ident_start(bytes[idx]) {
        return None;
    }
    let start = idx;
    while idx < bytes.len() && is_ident_byte(bytes[idx]) {
        idx += 1;
    }
    Some((s[start..idx].to_owned(), idx))
}

fn skip_balanced(s: &str, mut idx: usize, open: u8, close: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(idx) != Some(&open) {
        return None;
    }
    let mut depth = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut esc = false;
    while idx < bytes.len() {
        let b = bytes[idx];
        if esc {
            esc = false;
            idx += 1;
            continue;
        }
        if (in_sq || in_dq) && b == b'\\' {
            esc = true;
            idx += 1;
            continue;
        }
        if b == b'"' && !in_sq {
            in_dq = !in_dq;
        } else if b == b'\'' && !in_dq {
            in_sq = !in_sq;
        } else if !in_sq && !in_dq {
            if b == open {
                depth += 1;
            } else if b == close {
                depth -= 1;
                if depth == 0 {
                    return Some(idx + 1);
                }
            }
        }
        idx += 1;
    }
    None
}

fn count_param_arity(raw_params: &str) -> (usize, String) {
    let norm: String = raw_params.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = norm.trim();
    if trimmed.is_empty() {
        return (0, String::new());
    }
    let mut params: Vec<String> = Vec::new();
    let mut start = 0usize;
    let mut round = 0usize;
    let mut angle = 0usize;
    let mut square = 0usize;
    let mut curly = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut esc = false;
    let bytes = trimmed.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if esc {
            esc = false;
            continue;
        }
        if (in_sq || in_dq) && b == b'\\' {
            esc = true;
            continue;
        }
        if b == b'"' && !in_sq {
            in_dq = !in_dq;
        } else if b == b'\'' && !in_dq {
            in_sq = !in_sq;
        } else if !in_sq && !in_dq {
            match b {
                b'(' => round += 1,
                b')' => round = round.saturating_sub(1),
                b'<' => angle += 1,
                b'>' if idx > 0 && bytes[idx - 1] != b'-' && bytes[idx - 1] != b'=' => {
                    angle = angle.saturating_sub(1);
                }
                b'[' => square += 1,
                b']' => square = square.saturating_sub(1),
                b'{' => curly += 1,
                b'}' => curly = curly.saturating_sub(1),
                b',' if round == 0 && angle == 0 && square == 0 && curly == 0 => {
                    let seg = trimmed[start..idx].trim();
                    if !seg.is_empty() {
                        params.push(seg.to_owned());
                    }
                    start = idx + 1;
                }
                _ => {}
            }
        }
    }
    let tail = trimmed[start..].trim();
    if !tail.is_empty() {
        params.push(tail.to_owned());
    }
    let mut non_recv = params.len();
    if let Some(first) = params.first() {
        let low = first.trim();
        if matches!(low, "self" | "&self" | "&mut self" | "mut self" | "cls")
            || low.starts_with("self:")
            || low.starts_with("mut self:")
        {
            non_recv = non_recv.saturating_sub(1);
        }
    }
    (non_recv, norm)
}

fn try_parse_decl_at(lines: &[String], idx: usize) -> Option<DeclSig> {
    let head = strip_line_comment(&lines[idx]).trim();
    if head.is_empty() || head.starts_with('#') || head.starts_with("//") {
        return None;
    }

    for kw in ["fn", "def", "function", "func"] {
        let Some(pos) = find_kw_pos(head, kw) else {
            continue;
        };
        let prefix = head[..pos].trim();
        // Skip expressions/lambdas/calls inside assignments or statements where `fn` isn't a decl
        // header modifier (e.g. `let x: fn(i32) -> i32`, comments, or method calls).
        if !prefix.is_empty()
            && !prefix.split_whitespace().all(|tok| {
                tok == "pub"
                    || tok.starts_with("pub(")
                    || matches!(
                        tok,
                        "async" | "unsafe" | "const" | "export" | "default" | "extern" | "\"C\""
                    )
            })
        {
            continue;
        }
        // Build multi-line signature buffer up to closing `)`.
        let mut buf = String::new();
        let mut end_idx = idx;
        let max_idx = (idx + 15).min(lines.len().saturating_sub(1));
        for (k, line) in lines.iter().enumerate().take(max_idx + 1).skip(idx) {
            if k > idx {
                buf.push(' ');
            }
            buf.push_str(strip_line_comment(line).trim());
            end_idx = k;
            if let Some(open_pos) = buf.find('(')
                && skip_balanced(&buf, open_pos, b'(', b')').is_some()
            {
                // Keep scanning one more check for Go receiver `func (r *T) name(...)`
                let after_kw = buf[pos + kw.len()..].trim_start();
                if kw == "func" && after_kw.starts_with('(') {
                    if let Some(recv_end) = skip_balanced(
                        &buf,
                        pos + kw.len() + (buf[pos + kw.len()..].len() - after_kw.len()),
                        b'(',
                        b')',
                    ) && let Some((_, after_name)) = parse_ident_at(&buf, recv_end)
                    {
                        let rest = buf[after_name..].trim_start();
                        if rest.starts_with('(') {
                            let p_open = buf.len() - rest.len();
                            if skip_balanced(&buf, p_open, b'(', b')').is_some() {
                                break;
                            }
                        }
                    }
                    continue;
                }
                break;
            }
        }
        let Some(kw_pos) = find_kw_pos(&buf, kw) else {
            continue;
        };
        let mut cursor = kw_pos + kw.len();
        while cursor < buf.len() && buf.as_bytes()[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if kw == "func" && buf.as_bytes().get(cursor) == Some(&b'(') {
            cursor = skip_balanced(&buf, cursor, b'(', b')')?;
        }
        let (name, after_name) = parse_ident_at(&buf, cursor)?;
        let mut param_cursor = after_name;
        while param_cursor < buf.len() && buf.as_bytes()[param_cursor].is_ascii_whitespace() {
            param_cursor += 1;
        }
        if buf.as_bytes().get(param_cursor) == Some(&b'<') {
            param_cursor = skip_balanced(&buf, param_cursor, b'<', b'>')?;
            while param_cursor < buf.len() && buf.as_bytes()[param_cursor].is_ascii_whitespace() {
                param_cursor += 1;
            }
        }
        if buf.as_bytes().get(param_cursor) != Some(&b'(') {
            return None;
        }
        let param_end = skip_balanced(&buf, param_cursor, b'(', b')')?;
        let raw_params = &buf[param_cursor + 1..param_end - 1];
        let (arity, params_norm) = count_param_arity(raw_params);
        let ret_part = buf[param_end..]
            .split('{')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        return Some(DeclSig {
            name,
            kind: kw,
            start_line: idx + 1,
            end_line: end_idx + 1,
            arity: Some(arity),
            sig_norm: format!("({params_norm}) {ret_part}").trim().to_owned(),
        });
    }

    for (kw, kind) in [
        ("struct", "struct"),
        ("enum", "enum"),
        ("trait", "trait"),
        ("class", "class"),
        ("interface", "interface"),
    ] {
        let Some(pos) = find_kw_pos(head, kw) else {
            continue;
        };
        let prefix = head[..pos].trim();
        if !prefix.is_empty()
            && !prefix.split_whitespace().all(|tok| {
                tok == "pub" || tok.starts_with("pub(") || matches!(tok, "export" | "abstract")
            })
        {
            continue;
        }
        if let Some((name, after)) = parse_ident_at(head, pos + kw.len()) {
            let tail = head[after..]
                .split(['{', ';'])
                .next()
                .unwrap_or("")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            return Some(DeclSig {
                name,
                kind,
                start_line: idx + 1,
                end_line: idx + 1,
                arity: None,
                sig_norm: tail,
            });
        }
    }
    None
}

fn extract_decls_in_window(lines: &[String], lo: usize, hi: usize) -> Vec<DeclSig> {
    if lines.is_empty() || lo > lines.len() {
        return Vec::new();
    }
    let start_idx = lo.saturating_sub(1);
    let end_idx = hi.min(lines.len()).saturating_sub(1);
    let mut out = Vec::new();
    let mut idx = start_idx;
    while idx <= end_idx {
        if let Some(decl) = try_parse_decl_at(lines, idx) {
            let skip = decl.end_line.saturating_sub(idx + 1);
            out.push(decl);
            idx += 1 + skip;
        } else {
            idx += 1;
        }
    }
    out
}

fn overlaps(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> bool {
    a_start <= b_end && a_end >= b_start
}

/// Compares declaration headers overlapping `L1..=L2` against the proposed replacement lines.
pub fn detect_signature_changes(
    old_lines: &[String],
    new_lines: &[String],
    start_line: usize,
    old_end_line: usize,
    new_len: usize,
) -> Vec<ChangedSymbol> {
    let win_lo = start_line.saturating_sub(DECL_WINDOW_PAD).max(1);
    let old_win_hi = (old_end_line + DECL_WINDOW_PAD).min(old_lines.len());
    let new_end = if new_len == 0 {
        start_line
    } else {
        start_line + new_len - 1
    };
    let new_win_hi = (new_end + DECL_WINDOW_PAD).min(new_lines.len());

    let old_decls = extract_decls_in_window(old_lines, win_lo, old_win_hi);
    let new_decls = extract_decls_in_window(new_lines, win_lo, new_win_hi);

    let mut old_by_name: BTreeMap<&str, Vec<&DeclSig>> = BTreeMap::new();
    for d in &old_decls {
        if overlaps(d.start_line, d.end_line, start_line, old_end_line) {
            old_by_name.entry(d.name.as_str()).or_default().push(d);
        }
    }
    let mut new_by_name: BTreeMap<&str, Vec<&DeclSig>> = BTreeMap::new();
    for d in &new_decls {
        let touch_lo = if new_len == 0 {
            start_line.saturating_sub(1).max(1)
        } else {
            start_line
        };
        if overlaps(d.start_line, d.end_line, touch_lo, new_end) {
            new_by_name.entry(d.name.as_str()).or_default().push(d);
        }
    }

    let mut changed = Vec::new();
    let mut removed: Vec<&DeclSig> = Vec::new();
    for (name, olds) in &old_by_name {
        if let Some(news) = new_by_name.get(name) {
            for (o, n) in olds.iter().zip(news.iter()) {
                if o.arity != n.arity || o.sig_norm != n.sig_norm || o.kind != n.kind {
                    let reason = if o.arity != n.arity {
                        "arity"
                    } else {
                        "signature"
                    };
                    changed.push(ChangedSymbol {
                        sym: (*name).to_owned(),
                        kind: n.kind,
                        reason,
                        old_arity: o.arity,
                        new_arity: n.arity,
                        renamed_to: None,
                    });
                }
            }
        } else {
            removed.extend(olds.iter().copied());
        }
    }

    let mut added: Vec<&DeclSig> = Vec::new();
    for (name, news) in &new_by_name {
        if !old_by_name.contains_key(name) {
            // Only count `added` if an untouched identical declaration didn't already exist in `old_decls`
            if !old_decls
                .iter()
                .any(|od| od.name == *name && od.sig_norm == news[0].sig_norm)
            {
                added.extend(news.iter().copied());
            }
        }
    }

    if removed.len() == 1 && added.len() == 1 {
        let o = removed[0];
        let n = added[0];
        changed.push(ChangedSymbol {
            sym: o.name.clone(),
            kind: o.kind,
            reason: "renamed",
            old_arity: o.arity,
            new_arity: n.arity,
            renamed_to: Some(n.name.clone()),
        });
    } else {
        for o in removed {
            changed.push(ChangedSymbol {
                sym: o.name.clone(),
                kind: o.kind,
                reason: "removed",
                old_arity: o.arity,
                new_arity: None,
                renamed_to: None,
            });
        }
    }
    changed
}

fn is_transient_system_boundary(dir: &Path) -> bool {
    if dir.parent().is_none() {
        return true;
    }
    for var in ["HOME", "USERPROFILE"] {
        if let Some(home) = env::var_os(var).filter(|v| !v.is_empty()) {
            let home_path = client::strip_verbatim_prefix(PathBuf::from(home));
            if dir == home_path {
                return true;
            }
        }
    }
    let tmp = client::strip_verbatim_prefix(env::temp_dir());
    if dir == tmp {
        return true;
    }
    matches!(
        dir.to_string_lossy().as_ref(),
        "/" | "/tmp"
            | "/private/tmp"
            | "/var"
            | "/private/var"
            | "/var/folders"
            | "/private/var/folders"
    )
}

/// Resolves the project scope used for the `<2 ms` caller check.
pub fn resolve_patch_scope(canon_file: &Path, explicit_root: Option<&Path>) -> PathBuf {
    if let Some(r) = explicit_root {
        return r.to_path_buf();
    }
    let Some(start_dir) = canon_file.parent() else {
        return PathBuf::from(".");
    };
    let mut marker_dir: Option<PathBuf> = None;
    let mut cur = Some(start_dir);
    for _ in 0..8 {
        let Some(dir) = cur else {
            break;
        };
        if is_transient_system_boundary(dir) {
            break;
        }
        if dir.join(".git").exists() {
            return dir.to_path_buf();
        }
        if dir.join("Cargo.toml").exists()
            || dir.join("package.json").exists()
            || dir.join("pyproject.toml").exists()
            || dir.join("go.mod").exists()
        {
            marker_dir = Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    if let Some(dir) = marker_dir {
        return dir;
    }
    if let Some(name) = start_dir.file_name().and_then(|n| n.to_str())
        && matches!(name, "src" | "lib" | "pkg" | "app" | "tests" | "include")
        && let Some(parent) = start_dir.parent()
        && !is_transient_system_boundary(parent)
    {
        return parent.to_path_buf();
    }
    start_dir.to_path_buf()
}

fn is_definition_or_import_line(code: &str, sym: &str) -> bool {
    let trimmed = strip_line_comment(code).trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with("use ")
        || trimmed.starts_with("pub use ")
        || trimmed.starts_with("import ")
        || trimmed.starts_with("from ")
    {
        return true;
    }
    for kw in [
        "fn",
        "def",
        "function",
        "func",
        "struct",
        "enum",
        "trait",
        "class",
        "interface",
    ] {
        if let Some(pos) = find_kw_pos(trimmed, kw)
            && let Some((name, _)) = parse_ident_at(trimmed, pos + kw.len())
            && name == sym
        {
            return true;
        }
    }
    false
}

fn contains_ident_token(text: &str, sym: &str) -> bool {
    let bytes = text.as_bytes();
    let needle = sym.as_bytes();
    let mut idx = 0usize;
    while let Some(off) = bytes[idx..].windows(needle.len()).position(|w| w == needle) {
        let pos = idx + off;
        let left_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let right = pos + needle.len();
        let right_ok = right >= bytes.len() || !is_ident_byte(bytes[right]);
        if left_ok && right_ok {
            return true;
        }
        idx = pos + needle.len();
    }
    false
}

pub(crate) fn collect_safe_symbol_files(
    sym: &str,
    scope: &Path,
    no_wait: bool,
    client: &mut Option<client::HelperClient>,
    tried: &mut bool,
) -> Result<(Vec<(PathBuf, String)>, usize), String> {
    let is_skipped = |p: &Path| -> (bool, bool) {
        if is_forbidden_secret_path(p) || classify_sensitive_file(p) {
            return (true, true);
        }
        let lock = p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            matches!(
                n,
                "Cargo.lock"
                    | "package-lock.json"
                    | "pnpm-lock.yaml"
                    | "yarn.lock"
                    | "poetry.lock"
                    | "Gemfile.lock"
                    | "go.sum"
                    | "composer.lock"
                    | "flake.lock"
                    | "bun.lock"
                    | "bun.lockb"
            )
        });
        let art = p.components().any(|c| match c {
            Component::Normal(s) => ARTIFACT_DIRS
                .iter()
                .any(|a| s.to_string_lossy().eq_ignore_ascii_case(a)),
            _ => false,
        });
        (lock || art, false)
    };
    let g = GrepOpts {
        pattern: Some(sym.to_owned()),
        mode: "symbol",
        case: "sensitive",
        output: Output::Matches,
        scopes: vec![scope.to_path_buf()],
        agent: true,
        no_wait,
        limit: Some(500),
        per_file: Some(1),
        ..Default::default()
    };
    let rep = query_grep_with_fallback(&g, scope, client, tried)?;
    let base = rep["b"]
        .as_str()
        .map(|s| client::strip_verbatim_prefix(PathBuf::from(s)))
        .unwrap_or_else(|| scope.to_path_buf());
    let (mut files, mut seen, mut secrets) =
        (BTreeMap::<String, PathBuf>::new(), BTreeSet::new(), 0usize);
    for tup in rep["f"].as_array().into_iter().flatten() {
        let Some(parts) = tup.as_array().filter(|a| a.len() >= 3) else {
            continue;
        };
        let Some(rel_raw) = parts[0].as_str() else {
            continue;
        };
        let full = base.join(rel_raw);
        let (skip, sec) = is_skipped(&full);
        if skip {
            secrets += usize::from(sec);
            continue;
        }
        if parts[2]
            .as_array()
            .is_some_and(|r| r.iter().any(|x| x.as_str() == Some(REDACTED)))
        {
            secrets += 1;
            continue;
        }
        if !fs::symlink_metadata(&full).is_ok_and(|m| m.is_file()) {
            continue;
        }
        let Ok(canon) = fs::canonicalize(&full).map(client::strip_verbatim_prefix) else {
            continue;
        };
        let (cskip, csec) = is_skipped(&canon);
        if cskip || !canon.starts_with(scope) {
            secrets += usize::from(csec);
            continue;
        }
        if seen.insert(canon.clone()) {
            let rel = canon
                .strip_prefix(scope)
                .unwrap_or(&canon)
                .to_string_lossy()
                .replace('\\', "/");
            files.insert(rel, canon);
        }
    }
    Ok((files.into_iter().map(|(r, p)| (p, r)).collect(), secrets))
}

pub(crate) fn atomic_write_batch<'a>(
    items: impl IntoIterator<Item = (&'a Path, &'a [u8], &'a [u8])>,
) -> Result<(), String> {
    let mut written: Vec<(&Path, &[u8])> = Vec::new();
    for (canon, orig, next) in items {
        if let Err(err) = atomic_write_bytes(canon, next) {
            for (wp, wo) in written {
                let _ = atomic_write_bytes(wp, wo);
            }
            return Err(err);
        }
        written.push((canon, orig));
    }
    Ok(())
}

pub(crate) fn query_grep_with_fallback(
    grep_opts: &GrepOpts,
    scope: &Path,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<Value, String> {
    let force_tier0 = env::var_os("HYPERDRIVE_TIER0").is_some_and(|v| v == "1");
    if !force_tier0 && shared_client.is_none() && !*tried_connect {
        *tried_connect = true;
        if let Ok(c) = client::HelperClient::connect_or_spawn() {
            *shared_client = Some(c);
        }
    }
    if !force_tier0
        && let Some(c) = shared_client.as_mut()
        && let Ok(ScopeOutcome::Reply(r)) = helper_scope(c, grep_opts, scope)
    {
        return Ok(r);
    }
    tier0::search(grep_opts, scope)
}

pub(crate) fn check_callers(
    root: Option<&Path>,
    no_wait: bool,
    canon_file: &Path,
    edit_span: (usize, usize),
    changed: &[ChangedSymbol],
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Vec<CallerHit> {
    if changed.is_empty() {
        return Vec::new();
    }
    let scope = resolve_patch_scope(canon_file, root);
    let syms: Vec<&str> = changed.iter().take(3).map(|c| c.sym.as_str()).collect();
    let mut grep_opts = GrepOpts::default();
    if syms.len() == 1 {
        grep_opts.mode = "symbol";
        grep_opts.pattern = Some(syms[0].to_owned());
    } else {
        grep_opts.mode = "regex";
        grep_opts.pattern = Some(format!(r"\b(?:{})\b", syms.join("|")));
    }
    grep_opts.case = "sensitive";
    grep_opts.output = Output::Matches;
    grep_opts.scopes = vec![scope.clone()];
    grep_opts.agent = true;
    grep_opts.no_wait = no_wait;
    grep_opts.limit = Some(MAX_CALLER_HITS);
    grep_opts.per_file = Some(CALLER_PER_FILE);
    grep_opts.max_columns = Some(CALLER_LINE_CAP as u64);

    let Ok(reply) = query_grep_with_fallback(&grep_opts, &scope, shared_client, tried_connect)
    else {
        return Vec::new();
    };

    let base = reply["b"]
        .as_str()
        .map(|s| client::strip_verbatim_prefix(PathBuf::from(s)))
        .unwrap_or_else(|| scope.clone());
    let self_rel = canon_file
        .strip_prefix(&base)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"));

    let mut out = Vec::new();
    let mut seen: BTreeSet<(String, u64)> = BTreeSet::new();
    let mut masked_cache: BTreeMap<PathBuf, Option<Vec<String>>> = BTreeMap::new();
    for tuple in reply["f"].as_array().into_iter().flatten() {
        let Some(parts) = tuple.as_array().filter(|p| p.len() >= 3) else {
            continue;
        };
        let Some(rel) = parts[0].as_str() else {
            continue;
        };
        let norm_rel = rel.replace('\\', "/");
        if is_forbidden_secret_path(Path::new(&norm_rel)) {
            continue;
        }
        let hit_canon = fs::canonicalize(base.join(&norm_rel))
            .map(client::strip_verbatim_prefix)
            .unwrap_or_else(|_| base.join(&norm_rel));
        let ext = hit_canon
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_owned();
        let Some(rows) = parts[2].as_array() else {
            continue;
        };
        let file_masked = masked_cache
            .entry(hit_canon.clone())
            .or_insert_with(|| {
                let meta = fs::metadata(&hit_canon).ok()?;
                if meta.len() > 2 * 1024 * 1024 {
                    return None;
                }
                let raw = fs::read_to_string(&hit_canon).ok()?;
                let (lines, _, _) = split_file_lines(&raw);
                Some(crate::blast::mask_code_lines(&lines, &ext))
            })
            .as_deref();
        for row in rows {
            let Some(line_str) = row.as_str() else {
                continue;
            };
            if line_str == REDACTED {
                continue;
            }
            let Some((line_no_s, code)) = line_str.split_once(':') else {
                continue;
            };
            let Ok(line_no) = line_no_s.parse::<u64>() else {
                continue;
            };
            if self_rel.as_deref() == Some(norm_rel.as_str())
                && (edit_span.0 as u64..=edit_span.1 as u64).contains(&line_no)
            {
                continue;
            }
            let single_masked;
            let code_masked = if let Some(lines) = file_masked
                && let Some(disk_line) = lines.get((line_no.saturating_sub(1)) as usize)
            {
                disk_line.as_str()
            } else {
                single_masked = crate::blast::mask_code_lines(&[code.to_owned()], &ext);
                single_masked.first().map_or(code, String::as_str)
            };
            if !syms.iter().any(|s| contains_ident_token(code_masked, s)) {
                continue;
            }
            if syms.iter().any(|s| {
                contains_ident_token(code_masked, s) && is_definition_or_import_line(code_masked, s)
            }) {
                continue;
            }
            if seen.insert((norm_rel.clone(), line_no)) {
                out.push(CallerHit {
                    canon: hit_canon.clone(),
                    path: norm_rel.clone(),
                    line: line_no,
                    text: format::agent_clean(code.trim()),
                });
                if out.len() >= MAX_CALLER_HITS as usize {
                    return out;
                }
            }
        }
    }
    out
}

pub(crate) fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = parent.join(format!(".hyp-patch-{}-{nanos}.tmp", std::process::id()));
    let existing_perms = fs::metadata(target).ok().map(|m| m.permissions());
    fs::write(&tmp, bytes).map_err(|e| format!("failed to write temp patch file: {e}"))?;
    if let Some(perms) = existing_perms {
        let _ = fs::set_permissions(&tmp, perms);
    }
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to replace '{}': {e}", target.display()));
    }
    Ok(())
}

pub(crate) fn format_warnings(changed: &[ChangedSymbol], callers: &[CallerHit]) -> Vec<String> {
    if changed.is_empty() || callers.is_empty() {
        return Vec::new();
    }
    let mut warnings = Vec::with_capacity(changed.len());
    for c in changed {
        let matched = callers
            .iter()
            .filter(|hit| contains_ident_token(&hit.text, &c.sym))
            .count();
        if matched == 0 {
            continue;
        }
        let detail = match (c.reason, c.old_arity, c.new_arity, &c.renamed_to) {
            ("arity", Some(a), Some(b), _) => format!("arity {a}->{b}"),
            ("renamed", _, _, Some(to)) => format!("renamed -> {to}"),
            (other, _, _, _) => format!("{other} changed"),
        };
        warnings.push(format!(
            "{}: {detail}; {matched} caller(s) checked may need updating",
            c.sym
        ));
    }
    warnings
}

struct PatchReport<'a> {
    opts: &'a PatchOpts,
    canon_file: &'a Path,
    new_end: usize,
    old_hash: &'a str,
    new_hash: &'a str,
    changed: &'a [ChangedSymbol],
    callers: &'a [CallerHit],
    warnings: &'a [String],
    took_us: u64,
}

pub(crate) fn changed_json(c: &ChangedSymbol) -> Value {
    let mut item = json!({
        "sym": c.sym,
        "kind": c.kind,
        "reason": c.reason,
    });
    if let Some(a) = c.old_arity {
        item["old_arity"] = a.into();
    }
    if let Some(b) = c.new_arity {
        item["new_arity"] = b.into();
    }
    if let Some(to) = &c.renamed_to {
        item["renamed_to"] = to.clone().into();
    }
    item
}

pub(crate) fn write_toon_callers(
    out: &mut impl Write,
    callers: &[CallerHit],
    warnings: &[String],
) -> io::Result<()> {
    for hit in callers {
        let (p, _) = sanitize_line(&hit.path);
        let (t, _) = sanitize_line(&hit.text);
        writeln!(out, "{p}:{}: {t}", hit.line)?;
    }
    for warn in warnings {
        let (w, _) = sanitize_line(warn);
        writeln!(out, "# warn {w}")?;
    }
    Ok(())
}

fn build_json_reply(rep: &PatchReport<'_>, include_ok: bool) -> Value {
    let mut obj = serde_json::Map::new();
    if include_ok {
        obj.insert("ok".into(), true.into());
    }
    obj.insert(
        "path".into(),
        format::agent_clean(&rep.canon_file.to_string_lossy()).into(),
    );
    obj.insert("lines".into(), json!([rep.opts.start_line, rep.new_end]));
    obj.insert("old_hash".into(), rep.old_hash.into());
    obj.insert("new_hash".into(), rep.new_hash.into());
    if rep.opts.dry_run {
        obj.insert("dry_run".into(), true.into());
    }
    if !rep.changed.is_empty() {
        let ch: Vec<Value> = rep.changed.iter().map(changed_json).collect();
        obj.insert("changed".into(), Value::Array(ch));
    }
    if !rep.callers.is_empty() {
        let list: Vec<Value> = rep
            .callers
            .iter()
            .map(|c| json!([c.path, c.line, c.text]))
            .collect();
        obj.insert("callers".into(), Value::Array(list));
    }
    if !rep.warnings.is_empty() {
        obj.insert("warnings".into(), json!(rep.warnings));
    }
    obj.insert("us".into(), rep.took_us.into());
    Value::Object(obj)
}

fn write_toon_patch(out: &mut impl Write, rep: &PatchReport<'_>) -> io::Result<()> {
    let raw_path = rep.canon_file.to_string_lossy();
    let (clean_path, _) = sanitize_line(&raw_path);
    let path_tok = if clean_path.chars().any(|c| c.is_whitespace() || c == '=') {
        Value::String(clean_path.into_owned()).to_string()
    } else {
        clean_path.into_owned()
    };
    write!(
        out,
        "# patch {path_tok} lines={}-{} old_hash={} new_hash={} warnings={}",
        rep.opts.start_line,
        rep.new_end,
        rep.old_hash,
        rep.new_hash,
        rep.warnings.len()
    )?;
    if rep.opts.dry_run {
        write!(out, " dry_run")?;
    }
    writeln!(out)?;
    write_toon_callers(out, rep.callers, rep.warnings)?;
    writeln!(out, "# end")?;
    out.flush()
}

pub(crate) fn run_patch_with_client(
    _prog: &str,
    opts: PatchOpts,
    out: &mut impl Write,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    if opts.spec.is_some()
        || opts.apply
        || !opts.target_files.is_empty()
        || !opts.anchor_groups.is_empty()
        || (opts.start_line == 0 && opts.verify.is_some())
    {
        return run_spec_with_client(opts, out, shared_client, tried_connect);
    }
    let started = Instant::now();
    if is_forbidden_secret_path(&opts.path) {
        return Err(format!(
            "refusing to read or patch secret file: {}",
            opts.raw_path
        ));
    }
    let meta = fs::symlink_metadata(&opts.path)
        .map_err(|e| format!("cannot access '{}': {e}", opts.raw_path))?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", opts.raw_path));
    }
    let canon_file = client::strip_verbatim_prefix(
        fs::canonicalize(&opts.path)
            .map_err(|e| format!("cannot resolve '{}': {e}", opts.raw_path))?,
    );
    if is_forbidden_secret_path(&canon_file) {
        return Err(format!(
            "refusing to read or patch secret file: {}",
            opts.raw_path
        ));
    }

    let raw = fs::read_to_string(&canon_file)
        .map_err(|e| format!("cannot read '{}': {e}", opts.raw_path))?;
    let orig_bytes = raw.as_bytes().to_vec();
    let (old_lines, eol, trailing_nl) = split_file_lines(&raw);
    let total = old_lines.len();
    if opts.start_line > total || opts.end_line > total {
        return Err(format!(
            "line range {}-{} out of bounds for '{}' ({total} lines)",
            opts.start_line, opts.end_line, opts.raw_path
        ));
    }

    let old_slice = &old_lines[opts.start_line - 1..opts.end_line];
    let old_hash = range_hash(old_slice);
    if let Some(expected) = &opts.expected_hash
        && !(opts.dry_run && is_dummy_zero_hash(expected))
        && !old_hash.starts_with(expected)
    {
        return Err(format!(
            "hash mismatch on {}:{}-{}: expected @{expected}, actual @{old_hash}",
            opts.raw_path, opts.start_line, opts.end_line
        ));
    }

    let rep_text: Option<String> = match &opts.content {
        Some(c) => Some(c.clone()),
        None => {
            if !crate::is_headless_eval() && !io::stdin().is_terminal() {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("failed to read stdin: {e}"))?;
                if !buf.is_empty() { Some(buf) } else { None }
            } else {
                None
            }
        }
    };

    let Some(rep_raw) = rep_text else {
        if opts.dry_run {
            let rep = PatchReport {
                opts: &opts,
                canon_file: &canon_file,
                new_end: opts.end_line,
                old_hash: &old_hash,
                new_hash: &old_hash,
                changed: &[],
                callers: &[],
                warnings: &[],
                took_us: started.elapsed().as_micros() as u64,
            };
            if opts.agent && opts.toon && !opts.json {
                write_toon_patch(out, &rep).map_err(|e| e.to_string())?;
            } else if opts.agent || opts.json {
                let val = build_json_reply(&rep, opts.json && !opts.agent);
                serde_json::to_writer(&mut *out, &val).map_err(|e| e.to_string())?;
                out.write_all(b"\n").map_err(|e| e.to_string())?;
                out.flush().map_err(|e| e.to_string())?;
            } else {
                writeln!(
                    out,
                    "{}:{}-{} @{old_hash} (dry-run inspect)",
                    canon_file.display(),
                    opts.start_line,
                    opts.end_line
                )
                .map_err(|e| e.to_string())?;
                out.flush().map_err(|e| e.to_string())?;
            }
            return Ok(0);
        }
        return Err(crate::with_subcmd_usage(
            "patch",
            "missing replacement content (pass --content TEXT or pipe stdin)".into(),
        ));
    };

    let rep_lines = split_replacement_lines(&rep_raw);
    let new_hash = range_hash(&rep_lines);
    let new_end = if rep_lines.is_empty() {
        opts.start_line
    } else {
        opts.start_line + rep_lines.len() - 1
    };

    let mut new_lines = Vec::with_capacity(
        old_lines.len() - (opts.end_line - opts.start_line + 1) + rep_lines.len(),
    );
    new_lines.extend_from_slice(&old_lines[..opts.start_line - 1]);
    new_lines.extend(rep_lines.iter().cloned());
    new_lines.extend_from_slice(&old_lines[opts.end_line..]);

    if !opts.dry_run {
        if let Some(v) = &opts.verify {
            let scope = resolve_patch_scope(&canon_file, opts.root.as_deref());
            let _ = crate::patch_verify::detect_verify_cmd(&scope, v.as_deref())?;
        }
        let joined = render_joined(&new_lines, eol, trailing_nl);
        atomic_write_bytes(&canon_file, joined.as_bytes())?;
    }

    let check_enabled = !opts.no_check && !patch_check_disabled();
    let changed = if check_enabled {
        detect_signature_changes(
            &old_lines,
            &new_lines,
            opts.start_line,
            opts.end_line,
            rep_lines.len(),
        )
    } else {
        Vec::new()
    };
    let callers = if check_enabled && !changed.is_empty() {
        check_callers(
            opts.root.as_deref(),
            opts.no_wait,
            &canon_file,
            (opts.start_line, new_end),
            &changed,
            shared_client,
            tried_connect,
        )
    } else {
        Vec::new()
    };
    let warnings = format_warnings(&changed, &callers);
    if opts.verify.is_some() && !opts.dry_run {
        let scope = resolve_patch_scope(&canon_file, opts.root.as_deref());
        let rel = canon_file
            .strip_prefix(&scope)
            .unwrap_or(&canon_file)
            .to_string_lossy()
            .replace('\\', "/");
        return crate::patch_verify::run_verify_step_and_report(
            crate::patch_verify::VerifyContext {
                opts: &opts,
                scope: &scope,
                files: &[rel],
                pre_images: &[(canon_file, orig_bytes)],
                changed: &changed,
                callers: &callers,
                warnings: &warnings,
            },
            out,
            shared_client,
            tried_connect,
        );
    }
    let rep = PatchReport {
        opts: &opts,
        canon_file: &canon_file,
        new_end,
        old_hash: &old_hash,
        new_hash: &new_hash,
        changed: &changed,
        callers: &callers,
        warnings: &warnings,
        took_us: started.elapsed().as_micros() as u64,
    };

    if opts.agent && opts.toon && !opts.json {
        write_toon_patch(out, &rep).map_err(|e| e.to_string())?;
    } else if opts.agent || opts.json {
        let val = build_json_reply(&rep, opts.json && !opts.agent);
        serde_json::to_writer(&mut *out, &val).map_err(|e| e.to_string())?;
        out.write_all(b"\n").map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;
    } else {
        let tag = if opts.dry_run { "dry-run " } else { "" };
        writeln!(
            out,
            "{tag}patched {}:{}-{} ({old_hash} -> {new_hash})",
            canon_file.display(),
            opts.start_line,
            new_end
        )
        .map_err(|e| e.to_string())?;
        for w in &warnings {
            writeln!(out, "warning: {w}").map_err(|e| e.to_string())?;
        }
        for hit in &callers {
            writeln!(out, "  {}:{}: {}", hit.path, hit.line, hit.text)
                .map_err(|e| e.to_string())?;
        }
        out.flush().map_err(|e| e.to_string())?;
    }

    Ok(0)
}

#[derive(Debug, Clone)]
struct HunkSpec {
    path: String,
    old: String,
    new: String,
    expected_sha16: Option<String>,
    hint_line: Option<usize>,
    strip_ab_prefix: bool,
    range: Option<(usize, usize)>,
    replace_all: bool,
}

struct StagedFile {
    canon: PathBuf,
    rel: String,
    orig_bytes: Vec<u8>,
    new_text: String,
    new_spans: Vec<(usize, usize)>,
    changed: Vec<ChangedSymbol>,
    already_applied: bool,
    indent_normalized: bool,
    dry_hash: Option<(String, String)>,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_hex16(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for blk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([blk[i * 4], blk[i * 4 + 1], blk[i * 4 + 2], blk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let t1 = hh
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ ((!e) & g))
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                .wrapping_add((a & b) ^ (a & c) ^ (b & c));
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    format!("{:08x}{:08x}", h[0], h[1])
}

fn first_non_blank_line(raw: &str) -> &str {
    raw.lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
}

fn is_unified_diff_first_line(line: &str) -> bool {
    line.starts_with("diff ") || line.starts_with("--- ") || line.starts_with("Index: ")
}

fn load_spec_raw(opts: &PatchOpts) -> Result<(String, Option<PathBuf>), String> {
    if let Some(raw) = &opts.spec {
        let first = first_non_blank_line(raw);
        let t = first.trim_start();
        if t.starts_with('{')
            || t.starts_with('[')
            || t.starts_with("@@")
            || is_unified_diff_first_line(first)
        {
            return Ok((raw.clone(), None));
        }
        let p = {
            let direct = PathBuf::from(raw);
            if direct.is_relative()
                && let Some(r) = &opts.root
                && r.join(raw).exists()
            {
                r.join(raw)
            } else {
                direct
            }
        };
        if is_forbidden_secret_path(&p) {
            return Err(format!("refusing to read secret spec file: {raw}"));
        }
        let meta =
            fs::symlink_metadata(&p).map_err(|e| format!("cannot read spec '{raw}': {e}"))?;
        if !meta.is_file() {
            return Err(format!("spec '{raw}' is not a regular file"));
        }
        let spec_canon = fs::canonicalize(&p).map(client::strip_verbatim_prefix).ok();
        let text = fs::read_to_string(&p).map_err(|e| format!("cannot read spec '{raw}': {e}"))?;
        return Ok((text, spec_canon));
    }
    if crate::is_headless_eval() || io::stdin().is_terminal() {
        return Err("missing patch spec (pass --spec <FILE|INLINE> or pipe spec on stdin)".into());
    }
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("failed to read stdin spec: {e}"))?;
    if buf.trim().is_empty() {
        return Err("empty patch spec on stdin".into());
    }
    Ok((buf, None))
}

fn is_dummy_zero_hash(h: &str) -> bool {
    !h.is_empty() && h.bytes().all(|b| b == b'0')
}

fn json_line_bound(v: &Value, idx: usize, key: &str) -> Result<usize, String> {
    let n = match v {
        Value::Number(num) => num
            .as_u64()
            .and_then(|u| usize::try_from(u).ok())
            .ok_or_else(|| format!("hunk #{idx} invalid '{key}' line number"))?,
        Value::String(s) => s
            .trim()
            .strip_prefix(['L', 'l'])
            .unwrap_or(s.trim())
            .parse::<usize>()
            .map_err(|_| format!("hunk #{idx} invalid '{key}' line number '{s}'"))?,
        _ => return Err(format!("hunk #{idx} invalid '{key}' line value")),
    };
    if n == 0 {
        return Err(format!("hunk #{idx} '{key}' must be >= 1"));
    }
    Ok(n)
}

type RangeSpecItem = ((usize, usize), Option<String>);

fn parse_json_range_item(item: &Value, idx: usize) -> Result<Option<RangeSpecItem>, String> {
    if let Some(lv) = item.get("lines") {
        if let Some(s) = lv.as_str() {
            let (st, en, h) = parse_range_spec(s)?;
            return Ok(Some(((st, en), h)));
        }
        if let Some(arr) = lv.as_array() {
            let (st, en) = match arr.as_slice() {
                [a] => {
                    let v = json_line_bound(a, idx, "lines")?;
                    (v, v)
                }
                [a, b] => (
                    json_line_bound(a, idx, "lines")?,
                    json_line_bound(b, idx, "lines")?,
                ),
                _ => {
                    return Err(format!(
                        "hunk #{idx} 'lines' array must have 1 or 2 entries"
                    ));
                }
            };
            if en < st {
                return Err(format!("hunk #{idx} invalid line range {st}-{en}"));
            }
            return Ok(Some(((st, en), None)));
        }
        return Err(format!("hunk #{idx} invalid 'lines' value"));
    }
    if let Some(lv) = item.get("line") {
        if let Some(s) = lv.as_str() {
            let (st, en, h) = parse_range_spec(s)?;
            return Ok(Some(((st, en), h)));
        }
        let n = json_line_bound(lv, idx, "line")?;
        return Ok(Some(((n, n), None)));
    }
    if let Some(sv) = item.get("start") {
        let st = json_line_bound(sv, idx, "start")?;
        let en = match item.get("end") {
            Some(ev) => json_line_bound(ev, idx, "end")?,
            None => st,
        };
        if en < st {
            return Err(format!("hunk #{idx} invalid line range {st}-{en}"));
        }
        return Ok(Some(((st, en), None)));
    }
    if item.get("end").is_some() {
        return Err(format!("hunk #{idx} has 'end' without 'start'"));
    }
    Ok(None)
}

fn parse_json_hunks(raw: &str) -> Result<Vec<HunkSpec>, String> {
    let trimmed = raw.trim_start();
    let val: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON patch spec: {e}"))?;
    let arr = if let Some(obj) = val.as_object() {
        if let Some(key) = ["hunks", "files", "edits", "patches"]
            .into_iter()
            .find(|k| obj.contains_key(*k))
        {
            obj[key]
                .as_array()
                .ok_or_else(|| format!("patch spec '{key}' must be an array"))?
                .as_slice()
        } else {
            std::slice::from_ref(&val)
        }
    } else if let Some(a) = val.as_array() {
        a.as_slice()
    } else {
        return Err("invalid JSON patch spec: expected object or array".into());
    };
    if arr.is_empty() {
        return Err("patch spec contains zero hunks".into());
    }
    arr.iter()
        .enumerate()
        .map(|(idx, item)| {
            let path = item
                .get("path")
                .or_else(|| item.get("file"))
                .and_then(Value::as_str)
                .ok_or_else(|| format!("hunk #{idx} missing string 'path'"))?;
            let old_opt = item
                .get("old")
                .or_else(|| item.get("search"))
                .or_else(|| item.get("find"))
                .or_else(|| item.get("target"))
                .and_then(Value::as_str);
            let new_opt = item
                .get("new")
                .or_else(|| item.get("replace"))
                .or_else(|| item.get("replacement"))
                .or_else(|| item.get("content"))
                .and_then(Value::as_str);
            let range_info = parse_json_range_item(item, idx)?;
            let mut exp = item
                .get("expected_sha16")
                .or_else(|| item.get("expected_hash"))
                .or_else(|| item.get("sha16"))
                .or_else(|| item.get("hash"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            if exp.is_none()
                && let Some((_, Some(rh))) = &range_info
            {
                exp = Some(rh.clone());
            }
            if let Some(app) = item.get("append").and_then(Value::as_str) {
                if app.is_empty() {
                    return Err(format!("hunk #{idx} 'append' text cannot be empty"));
                }
                return Ok(HunkSpec {
                    path: path.to_owned(),
                    old: APPEND_EOF_SENTINEL.to_owned(),
                    new: app.to_owned(),
                    expected_sha16: exp,
                    hint_line: None,
                    strip_ab_prefix: false,
                    range: None,
                    replace_all: false,
                });
            }
            if let Some(old) = old_opt {
                let new = new_opt.ok_or_else(|| format!("hunk #{idx} missing string 'new'"))?;
                return Ok(HunkSpec {
                    path: path.to_owned(),
                    old: old.to_owned(),
                    new: new.to_owned(),
                    expected_sha16: exp,
                    hint_line: range_info.map(|((st, _), _)| st),
                    strip_ab_prefix: false,
                    range: None,
                    replace_all: item.get("all").and_then(Value::as_bool).unwrap_or(false),
                });
            }
            let Some((range, _)) = range_info else {
                return Err(format!(
                    "hunk #{idx} missing 'old'/'search' anchor or 'start'/'end'/'lines' range"
                ));
            };
            let new = new_opt
                .ok_or_else(|| format!("hunk #{idx} missing replacement 'content' or 'new'"))?;
            Ok(HunkSpec {
                path: path.to_owned(),
                old: String::new(),
                new: new.to_owned(),
                expected_sha16: exp,
                hint_line: Some(range.0),
                strip_ab_prefix: false,
                range: Some(range),
                replace_all: false,
            })
        })
        .collect()
}

fn parse_hunks(raw: &str) -> Result<Vec<HunkSpec>, String> {
    let first = first_non_blank_line(raw);
    let trimmed_first = first.trim_start();
    if trimmed_first.starts_with('{') || trimmed_first.starts_with('[') {
        return parse_json_hunks(raw);
    }
    if is_unified_diff_first_line(first) {
        return parse_unified_diff_hunks(raw);
    }
    parse_toon_hunks(raw)
}

fn clean_diff_header_path(raw: &str) -> String {
    let before_tab = raw.split('\t').next().unwrap_or(raw).trim();
    before_tab.trim_matches('"').to_owned()
}

fn parse_unified_hunk_header(line: &str) -> Result<(usize, usize, usize), String> {
    let rest = line
        .strip_prefix("@@ ")
        .ok_or_else(|| format!("invalid unified diff hunk header: '{line}'"))?;
    let body = rest
        .split_once(" @@")
        .map(|(b, _)| b.trim())
        .ok_or_else(|| format!("invalid unified diff hunk header: '{line}'"))?;
    let mut parts = body.split_whitespace();
    let old_part = parts
        .next()
        .and_then(|s| s.strip_prefix('-'))
        .ok_or_else(|| format!("invalid unified diff old range in '{line}'"))?;
    let new_part = parts
        .next()
        .and_then(|s| s.strip_prefix('+'))
        .ok_or_else(|| format!("invalid unified diff new range in '{line}'"))?;
    let parse_pair = |spec: &str| -> Result<(usize, usize), String> {
        match spec.split_once(',') {
            Some((a, b)) => Ok((
                a.parse()
                    .map_err(|_| format!("invalid line number '{spec}' in '{line}'"))?,
                b.parse()
                    .map_err(|_| format!("invalid line count '{spec}' in '{line}'"))?,
            )),
            None => Ok((
                spec.parse()
                    .map_err(|_| format!("invalid line number '{spec}' in '{line}'"))?,
                1,
            )),
        }
    };
    let (old_start, old_count) = parse_pair(old_part)?;
    let (_, new_count) = parse_pair(new_part)?;
    Ok((old_start, old_count, new_count))
}

fn parse_unified_diff_hunks(raw: &str) -> Result<Vec<HunkSpec>, String> {
    let lines: Vec<&str> = raw
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let mut hunks = Vec::new();
    let mut i = 0usize;
    let mut cur_path: Option<(String, bool)> = None;
    let mut pending_old: Option<String> = None;

    while i < lines.len() {
        let line = lines[i];
        if line.trim().is_empty() {
            i += 1;
            continue;
        }
        if line.starts_with("diff ")
            || line.starts_with("Index: ")
            || line.starts_with("index ")
            || line.starts_with("old mode ")
            || line.starts_with("new mode ")
            || line.starts_with("====")
        {
            pending_old = None;
            if line.starts_with("diff ") || line.starts_with("Index: ") {
                cur_path = None;
            }
            i += 1;
            continue;
        }
        if line.starts_with("rename from ") || line.starts_with("rename to ") {
            return Err("unified diff file renames are not supported".into());
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            let p = clean_diff_header_path(rest);
            if p == "/dev/null" {
                return Err("unified diff file creation (/dev/null) is not supported".into());
            }
            pending_old = Some(p);
            i += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            let new_p = clean_diff_header_path(rest);
            if new_p == "/dev/null" {
                return Err("unified diff file deletion (/dev/null) is not supported".into());
            }
            let Some(old_p) = pending_old.take() else {
                return Err(format!("unexpected '+++ {new_p}' without preceding '--- '"));
            };
            let (strip_ab, same) = match (old_p.strip_prefix("a/"), new_p.strip_prefix("b/")) {
                (Some(oa), Some(nb)) => (true, oa == nb),
                _ => (false, old_p == new_p),
            };
            if !same {
                return Err(format!(
                    "unified diff file renames are not supported ('{old_p}' -> '{new_p}')"
                ));
            }
            cur_path = Some((new_p, strip_ab));
            i += 1;
            continue;
        }
        if line.starts_with("@@ ") {
            let Some((ref path, strip_ab)) = cur_path else {
                return Err(format!(
                    "unified diff hunk '{line}' missing preceding '--- '/'+++ ' file header"
                ));
            };
            let (old_start, old_count, new_count) = parse_unified_hunk_header(line)?;
            i += 1;
            let mut old_lines = Vec::new();
            let mut new_lines = Vec::new();
            while i < lines.len() {
                let l = lines[i];
                if l.starts_with("@@ ") || l.starts_with("diff ") || l.starts_with("Index: ") {
                    break;
                }
                if l.starts_with("--- ")
                    && lines.get(i + 1).is_some_and(|nx| nx.starts_with("+++ "))
                {
                    break;
                }
                if l.starts_with("\\ No newline at end of file") {
                    i += 1;
                    continue;
                }
                if let Some(s) = l.strip_prefix(' ') {
                    old_lines.push(s);
                    new_lines.push(s);
                } else if let Some(s) = l.strip_prefix('-') {
                    old_lines.push(s);
                } else if let Some(s) = l.strip_prefix('+') {
                    new_lines.push(s);
                } else if l.is_empty() {
                    if old_lines.len() < old_count || new_lines.len() < new_count {
                        old_lines.push("");
                        new_lines.push("");
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    return Err(format!("unexpected unified diff line in '{path}': '{l}'"));
                }
                i += 1;
            }
            if old_lines.is_empty() {
                return Err(format!(
                    "unified diff hunk for '{path}' has empty context/old anchor"
                ));
            }
            hunks.push(HunkSpec {
                path: path.clone(),
                old: old_lines.join("\n"),
                new: new_lines.join("\n"),
                expected_sha16: None,
                hint_line: (old_start > 0).then_some(old_start),
                strip_ab_prefix: strip_ab,
                range: None,
                replace_all: false,
            });
            continue;
        }
        return Err(format!("unexpected unified diff header line: '{line}'"));
    }
    if hunks.is_empty() {
        return Err("patch spec contains zero hunks".into());
    }
    Ok(hunks)
}

fn parse_toon_hunks(raw: &str) -> Result<Vec<HunkSpec>, String> {
    #[derive(Clone, Copy, PartialEq)]
    enum State {
        Seek,
        WaitSep,
        Old,
        New,
    }
    let (mut hunks, mut st) = (Vec::new(), State::Seek);
    let (mut path, mut sha) = (String::new(), None);
    let (mut old, mut new) = (Vec::<String>::new(), Vec::<String>::new());
    let flush = |hunks: &mut Vec<HunkSpec>,
                 p: &mut String,
                 s: &mut Option<String>,
                 o: &mut Vec<String>,
                 n: &mut Vec<String>| {
        if !p.is_empty() {
            hunks.push(HunkSpec {
                path: std::mem::take(p),
                old: o.join("\n"),
                new: n.join("\n"),
                expected_sha16: s.take(),
                hint_line: None,
                strip_ab_prefix: false,
                range: None,
                replace_all: false,
            });
            o.clear();
            n.clear();
        }
    };
    for line in raw.lines().map(|l| l.strip_suffix('\r').unwrap_or(l)) {
        match st {
            State::Seek | State::New if line.starts_with("@@ ") || line == "@@@" => {
                if st == State::New {
                    flush(&mut hunks, &mut path, &mut sha, &mut old, &mut new);
                    st = State::Seek;
                }
                if let Some(head) = line.strip_prefix("@@ ").map(str::trim) {
                    let (p, h) = head
                        .rsplit_once('@')
                        .filter(|(_, h)| h.len() >= 4 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                        .map_or((head, None), |(p, h)| (p, Some(h.to_ascii_lowercase())));
                    path = p.to_owned();
                    sha = h;
                    st = State::WaitSep;
                }
            }
            State::WaitSep if line == "---" => st = State::Old,
            State::WaitSep if !line.trim().is_empty() => {
                return Err(format!("expected '---' after @@ {path}, got '{line}'"));
            }
            State::Old if line == "+++" => st = State::New,
            State::Old => old.push(line.to_owned()),
            State::New => new.push(line.to_owned()),
            _ if line.trim().is_empty() => {}
            _ => return Err(format!("unexpected TOON patch line: '{line}'")),
        }
    }
    if st == State::New {
        flush(&mut hunks, &mut path, &mut sha, &mut old, &mut new);
    } else if st != State::Seek {
        return Err(format!("incomplete TOON hunk for '{path}'"));
    }
    if hunks.is_empty() {
        return Err("patch spec contains zero hunks".into());
    }
    Ok(hunks)
}

fn normalize_hunk_eol(buf: &str, text: &str) -> String {
    if buf.contains("\r\n") && !text.contains("\r\n") {
        text.replace('\n', "\r\n")
    } else {
        text.to_owned()
    }
}

fn nearest_line_with_index(buf: &str, old: &str) -> (String, Option<usize>) {
    let lines: Vec<&str> = buf.lines().collect();
    let mut probes: Vec<&str> = old
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if probes.is_empty() {
        return ("0 matches".into(), None);
    }
    probes.sort_by_key(|l| std::cmp::Reverse(l.len()));
    for probe in &probes {
        if let Some((idx, line)) = lines
            .iter()
            .enumerate()
            .find(|(_, l)| l.trim() == *probe || l.contains(*probe))
        {
            let red = crate::slice::redact_secret_line(line.trim());
            return (
                format!("0 matches; nearest L{}: '{red}'", idx + 1),
                Some(idx + 1),
            );
        }
    }
    let toks: Vec<&str> = probes
        .iter()
        .flat_map(|p| p.split(|c: char| !c.is_ascii_alphanumeric() && c != '_'))
        .filter(|t| t.len() >= 3)
        .collect();
    if let Some((idx, line, score)) = lines
        .iter()
        .enumerate()
        .map(|(i, l)| (i, l, toks.iter().filter(|t| l.contains(**t)).count()))
        .max_by_key(|x| x.2)
        && score > 0
    {
        let red = crate::slice::redact_secret_line(line.trim());
        return (
            format!("0 matches; nearest L{}: '{red}'", idx + 1),
            Some(idx + 1),
        );
    }
    ("0 matches".into(), None)
}

fn resolve_target_in_root(
    raw_path: &str,
    strip_ab_prefix: bool,
    canon_root: &Path,
) -> Result<(PathBuf, String), String> {
    if raw_path.trim().is_empty() {
        return Err("hunk path cannot be empty".into());
    }
    let effective = if strip_ab_prefix
        && let Some(stripped) = raw_path
            .strip_prefix("b/")
            .or_else(|| raw_path.strip_prefix("a/"))
        && !stripped.is_empty()
        && fs::symlink_metadata(canon_root.join(raw_path)).is_err()
        && fs::symlink_metadata(canon_root.join(stripped)).is_ok()
    {
        stripped
    } else {
        raw_path
    };
    let rel_or_abs = Path::new(effective);
    if rel_or_abs.components().any(|c| c == Component::ParentDir) {
        return Err(format!("path '{effective}' escapes workspace root"));
    }
    if is_forbidden_secret_path(rel_or_abs) {
        return Err(format!(
            "refusing to read or patch secret file: {effective}"
        ));
    }
    let candidate = if rel_or_abs.is_absolute() {
        rel_or_abs.to_path_buf()
    } else {
        canon_root.join(rel_or_abs)
    };
    let meta = fs::symlink_metadata(&candidate)
        .map_err(|e| format!("cannot access '{effective}': {e}"))?;
    if !meta.is_file() {
        return Err(format!(
            "'{effective}' is not a regular file (symlinks disallowed)"
        ));
    }
    let canon = client::strip_verbatim_prefix(
        fs::canonicalize(&candidate).map_err(|e| format!("cannot resolve '{effective}': {e}"))?,
    );
    if !canon.starts_with(canon_root) {
        return Err(format!(
            "path '{effective}' ({}) is outside workspace root {}",
            canon.display(),
            canon_root.display()
        ));
    }
    if is_forbidden_secret_path(&canon) {
        return Err(format!(
            "refusing to read or patch secret file: {effective}"
        ));
    }
    let rel = canon
        .strip_prefix(canon_root)
        .unwrap_or(&canon)
        .to_string_lossy()
        .replace('\\', "/");
    Ok((canon, rel))
}

fn actual_lines_hint(buf: &str, hint_line: Option<usize>) -> String {
    let Some(hl) = hint_line else {
        return String::new();
    };
    let lines: Vec<&str> = buf.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let lo = hl.saturating_sub(3).max(1);
    let hi = (hl + 3).min(lines.len());
    let mut s = format!("; actual L{lo}-L{hi}: ");
    for ln in lo..=hi {
        if ln > lo {
            s.push_str(" | ");
        }
        let red = crate::slice::redact_secret_line(lines[ln - 1].trim());
        s.push_str(&format!("{ln}:{red}"));
        if s.len() >= 340 {
            break;
        }
    }
    s
}

type RangeEditResult =
    Result<(String, Vec<(usize, usize)>, bool, Option<(String, String)>), String>;

fn check_hunk_hash(
    rel: &str,
    exp: &str,
    got_sha16: &str,
    got_rhash: &str,
    dry_run: bool,
) -> Result<Option<(String, String)>, String> {
    if dry_run && is_dummy_zero_hash(exp) {
        return Ok(Some((got_rhash.to_owned(), got_sha16.to_owned())));
    }
    let ok = if exp.len() <= 8 {
        got_rhash.starts_with(exp)
    } else {
        got_sha16.starts_with(exp)
    };
    if !ok {
        return Err(format!(
            "sha mismatch on '{rel}': expected @{exp}, got sha16 @{got_sha16} / range @{got_rhash}"
        ));
    }
    Ok(None)
}

fn apply_range_hunks_on_file(
    rel: &str,
    orig_bytes: &[u8],
    orig_text: &str,
    range_hunks: &[&HunkSpec],
    dry_run: bool,
) -> RangeEditResult {
    let (orig_lines, eol, trailing_nl) = split_file_lines(orig_text);
    let total = orig_lines.len();
    let got_sha16 = sha256_hex16(orig_bytes);
    let mut items: Vec<(usize, usize, Vec<String>, bool)> = Vec::with_capacity(range_hunks.len());
    let mut dry_hash = None;
    for h in range_hunks {
        let (st, en) = h.range.unwrap();
        if st == 0 || en < st || st > total || en > total {
            return Err(format!(
                "line range L{st}-L{en} out of bounds for '{rel}' ({total} lines)"
            ));
        }
        let old_slice = &orig_lines[st - 1..en];
        let got_rhash = range_hash(old_slice);
        if let Some(exp) = &h.expected_sha16
            && let Some(dh) = check_hunk_hash(rel, exp, &got_sha16, &got_rhash, dry_run)?
        {
            dry_hash = Some(dh);
        }
        let rep_lines = split_replacement_lines(&h.new);
        let already = old_slice == rep_lines.as_slice();
        items.push((st, en, rep_lines, already));
    }
    items.sort_by_key(|x| (x.0, x.1));
    for w in items.windows(2) {
        if w[1].0 <= w[0].1 {
            return Err(format!(
                "overlapping line ranges L{}-L{} and L{}-L{} in '{rel}'",
                w[0].0, w[0].1, w[1].0, w[1].1
            ));
        }
    }
    let mut out_lines: Vec<String> = Vec::with_capacity(total);
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(items.len());
    let mut all_already = true;
    let mut cur = 0usize;
    for (st, en, rep, already) in items {
        all_already &= already;
        out_lines.extend_from_slice(&orig_lines[cur..st - 1]);
        let new_start = out_lines.len() + 1;
        out_lines.extend(rep.iter().cloned());
        let new_end = if rep.is_empty() {
            new_start
        } else {
            new_start + rep.len() - 1
        };
        spans.push((new_start, new_end));
        cur = en;
    }
    out_lines.extend_from_slice(&orig_lines[cur..]);
    let next = if all_already {
        orig_text.to_owned()
    } else {
        render_joined(&out_lines, eol, trailing_nl)
    };
    Ok((next, spans, all_already, dry_hash))
}

fn leading_hws(s: &str) -> &str {
    let trimmed_len = s.trim_start_matches([' ', '\t']).len();
    &s[..s.len() - trimmed_len]
}

fn split_trimmed_lines(s: &str) -> Vec<&str> {
    let body = s.strip_suffix('\n').unwrap_or(s);
    let body = body.strip_suffix('\r').unwrap_or(body);
    if body.is_empty() {
        return Vec::new();
    }
    body.split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect()
}

fn is_indent_sensitive_file(path: &Path) -> bool {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if name.eq_ignore_ascii_case("makefile") || name.eq_ignore_ascii_case("gnumakefile") {
        return true;
    }
    path.extension().and_then(|s| s.to_str()).is_some_and(|e| {
        matches!(
            e.to_ascii_lowercase().as_str(),
            "py" | "pyi" | "yaml" | "yml" | "mk"
        )
    })
}

fn ends_with_colon_code(line: &str) -> bool {
    let masked = crate::blast::mask_code_lines(&[line.to_owned()], "py");
    masked
        .first()
        .map_or_else(|| line.trim_end(), |s| s.trim_end())
        .ends_with(':')
}

fn format_exact_disk_window(
    win: &[(usize, usize, usize, &str, &str)],
    disk: &[(usize, usize, usize, &str, &str)],
) -> String {
    let base_idx = win
        .first()
        .and_then(|w0| disk.iter().position(|d| d.0 == w0.0))
        .unwrap_or(0);
    win.iter()
        .enumerate()
        .take(12)
        .map(|(off, row)| {
            let red = crate::slice::redact_secret_line(row.3);
            format!("L{}: {red}", base_idx + off + 1)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn try_unique_trimmed_cas(
    canon: &Path,
    rel: &str,
    cur_text: &str,
    old_n: &str,
    new_n: &str,
) -> Result<Option<(usize, usize, String)>, String> {
    let old_lines = split_trimmed_lines(old_n);
    if old_lines.len() < 2 || old_lines.iter().filter(|l| !l.trim().is_empty()).count() < 2 {
        return Ok(None);
    }
    let old_trimmed: Vec<&str> = old_lines.iter().map(|l| l.trim()).collect();

    let mut disk: Vec<(usize, usize, usize, &str, &str)> = Vec::new();
    let bytes = cur_text.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let nl = bytes[pos..].iter().position(|&b| b == b'\n');
        let (end_excl, end_incl) = match nl {
            Some(off) => {
                let lf = pos + off;
                let ee = if lf > pos && bytes[lf - 1] == b'\r' {
                    lf - 1
                } else {
                    lf
                };
                (ee, lf + 1)
            }
            None => (bytes.len(), bytes.len()),
        };
        let raw = &cur_text[pos..end_excl];
        disk.push((pos, end_excl, end_incl, raw, raw.trim()));
        pos = end_incl;
    }

    let k = old_trimmed.len();
    if disk.len() < k {
        return Ok(None);
    }
    let mut matched_idx: Option<usize> = None;
    for w in 0..=disk.len() - k {
        if (0..k).all(|j| disk[w + j].4 == old_trimmed[j]) {
            if matched_idx.is_some() {
                return Ok(None);
            }
            matched_idx = Some(w);
        }
    }
    let Some(w) = matched_idx else {
        return Ok(None);
    };
    let win = &disk[w..w + k];
    let win_start = win[0].0;
    let win_end = win[k - 1].1;

    if new_n.is_empty() {
        let del_end = win[k - 1].2;
        if del_end == win_end && win_start > 0 {
            let nl_before = if win_start >= 2 && &bytes[win_start - 2..win_start] == b"\r\n" {
                win_start - 2
            } else {
                win_start - 1
            };
            return Ok(Some((nl_before, win_end, String::new())));
        }
        return Ok(Some((win_start, del_end, String::new())));
    }

    let eol = if cur_text.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let new_lines = split_trimmed_lines(new_n);
    if new_lines.is_empty() {
        return Ok(Some((win_start, win_end, String::new())));
    }

    let disk_ws0 = leading_hws(win[0].3);
    let old_ws0 = leading_hws(old_lines[0]);
    let old_tail_flat = old_lines[1..]
        .iter()
        .filter(|l| !l.trim().is_empty())
        .all(|l| leading_hws(l).is_empty());
    let disk_tail_has_ws = win[1..]
        .iter()
        .any(|row| !row.4.is_empty() && !leading_hws(row.3).is_empty());
    let is_closer = |s: &str| matches!(s.trim_start().as_bytes().first(), Some(b'}' | b']' | b')'));

    let adjusted: Vec<String> = if old_tail_flat && disk_tail_has_ws {
        let inner_end = new_lines.len().saturating_sub(usize::from(
            new_lines.len() > 1 && is_closer(new_lines[new_lines.len() - 1]),
        ));
        let new_tail_flat = new_lines[1..inner_end]
            .iter()
            .filter(|l| !l.trim().is_empty())
            .all(|l| leading_hws(l).is_empty());
        if new_tail_flat {
            if is_indent_sensitive_file(canon) {
                let colons_preserved = old_lines.len() == new_lines.len()
                    && (0..old_lines.len()).all(|idx| {
                        ends_with_colon_code(old_lines[idx]) == ends_with_colon_code(new_lines[idx])
                    });
                if !colons_preserved {
                    return Err(format!(
                        "stripped-indent CAS aborted on '{rel}' to protect indentation; exact disk lines:\n{}",
                        format_exact_disk_window(win, &disk)
                    ));
                }
                new_lines
                    .iter()
                    .enumerate()
                    .map(|(idx, &line)| {
                        if line.trim().is_empty() {
                            String::new()
                        } else {
                            let ws = leading_hws(win[idx].3);
                            format!("{ws}{}", line.trim_start_matches([' ', '\t']))
                        }
                    })
                    .collect()
            } else {
                let disk_body_ws = win[1..]
                    .iter()
                    .find(|row| !row.4.is_empty() && !is_closer(row.4))
                    .or_else(|| win[1..].iter().find(|row| !row.4.is_empty()))
                    .map_or(disk_ws0, |row| leading_hws(row.3));
                let disk_close_ws = win
                    .last()
                    .filter(|row| is_closer(row.4))
                    .map_or(disk_ws0, |row| leading_hws(row.3));
                new_lines
                    .iter()
                    .enumerate()
                    .map(|(idx, &line)| {
                        if line.trim().is_empty() {
                            return String::new();
                        }
                        let line_ws = leading_hws(line);
                        if idx == 0 {
                            if let Some(rest) = line.strip_prefix(old_ws0) {
                                format!("{disk_ws0}{rest}")
                            } else {
                                format!("{disk_ws0}{}", line.trim_start())
                            }
                        } else if !line_ws.is_empty() {
                            format!("{disk_ws0}{line}")
                        } else if idx + 1 == new_lines.len() && is_closer(line) {
                            format!("{disk_close_ws}{line}")
                        } else {
                            format!("{disk_body_ws}{line}")
                        }
                    })
                    .collect()
            }
        } else {
            new_lines
                .iter()
                .map(|&line| {
                    if line.trim().is_empty() {
                        String::new()
                    } else if !old_ws0.is_empty() {
                        if let Some(rest) = line.strip_prefix(old_ws0) {
                            format!("{disk_ws0}{rest}")
                        } else {
                            line.to_owned()
                        }
                    } else {
                        format!("{disk_ws0}{line}")
                    }
                })
                .collect()
        }
    } else {
        let min_pos = old_lines
            .iter()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
            .min_by_key(|(_, l)| leading_hws(l).len())
            .map(|(idx, _)| idx)
            .unwrap_or(0);
        let old_base = leading_hws(old_lines[min_pos]);
        let disk_base = leading_hws(win[min_pos].3);
        new_lines
            .iter()
            .map(|&line| {
                if line.trim().is_empty() {
                    String::new()
                } else if let Some(rest) = line.strip_prefix(old_base) {
                    format!("{disk_base}{rest}")
                } else {
                    line.to_owned()
                }
            })
            .collect()
    };

    Ok(Some((win_start, win_end, adjusted.join(eol))))
}

fn try_unique_nonblank_trimmed_cas(
    canon: &Path,
    cur_text: &str,
    old_n: &str,
    new_n: &str,
) -> Option<(usize, usize, String)> {
    if is_indent_sensitive_file(canon) {
        return None;
    }
    let old_lines = split_trimmed_lines(old_n);
    let nonblank_old: Vec<(usize, &str)> = old_lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| {
            let t = l.trim();
            (!t.is_empty()).then_some((i, t))
        })
        .collect();
    if nonblank_old.len() < 2 {
        return None;
    }

    let mut disk: Vec<(usize, usize, usize, &str, &str)> = Vec::new();
    let bytes = cur_text.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let nl = bytes[pos..].iter().position(|&b| b == b'\n');
        let (end_excl, end_incl) = match nl {
            Some(off) => {
                let lf = pos + off;
                let ee = if lf > pos && bytes[lf - 1] == b'\r' {
                    lf - 1
                } else {
                    lf
                };
                (ee, lf + 1)
            }
            None => (bytes.len(), bytes.len()),
        };
        let raw = &cur_text[pos..end_excl];
        disk.push((pos, end_excl, end_incl, raw, raw.trim()));
        pos = end_incl;
    }

    let mut matched: Option<(usize, usize)> = None;
    for start_d in 0..disk.len() {
        if disk[start_d].4 != nonblank_old[0].1 {
            continue;
        }
        let mut d_idx = start_d;
        let mut ok = true;
        for &(_, want) in &nonblank_old[1..] {
            let mut blanks = 0usize;
            loop {
                d_idx += 1;
                if d_idx >= disk.len() {
                    ok = false;
                    break;
                }
                if disk[d_idx].4.is_empty() {
                    blanks += 1;
                    if blanks > 2 {
                        ok = false;
                        break;
                    }
                    continue;
                }
                if disk[d_idx].4 != want {
                    ok = false;
                }
                break;
            }
            if !ok {
                break;
            }
        }
        if ok {
            if matched.is_some() {
                return None;
            }
            matched = Some((start_d, d_idx));
        }
    }

    let (w_first, w_last) = matched?;
    let win_start = disk[w_first].0;
    let win_end = disk[w_last].1;
    if new_n.is_empty() {
        return Some((win_start, disk[w_last].2, String::new()));
    }
    let eol = if cur_text.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let new_lines = split_trimmed_lines(new_n);
    let old_base = old_lines
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| leading_hws(l))
        .min_by_key(|ws| ws.len())
        .unwrap_or("");
    let disk_base = disk[w_first..=w_last]
        .iter()
        .filter(|r| !r.4.is_empty())
        .map(|r| leading_hws(r.3))
        .min_by_key(|ws| ws.len())
        .unwrap_or("");
    let adjusted: Vec<String> = new_lines
        .iter()
        .map(|&line| {
            if line.trim().is_empty() {
                String::new()
            } else if let Some(rest) = line.strip_prefix(old_base) {
                format!("{disk_base}{rest}")
            } else {
                line.to_owned()
            }
        })
        .collect();
    Some((win_start, win_end, adjusted.join(eol)))
}

fn apply_anchor_replace_all(
    cur_text: &str,
    old_n: &str,
    new_n: &str,
    matches: &[usize],
) -> (String, Vec<(usize, usize)>) {
    let mut out_text = String::with_capacity(cur_text.len());
    let mut spans = Vec::with_capacity(matches.len());
    let mut last = 0usize;
    for &off in matches {
        out_text.push_str(&cur_text[last..off]);
        let start_line = out_text.matches('\n').count() + 1;
        out_text.push_str(new_n);
        let end_line = start_line + new_n.matches('\n').count();
        spans.push((start_line, end_line));
        last = off + old_n.len();
    }
    out_text.push_str(&cur_text[last..]);
    (out_text, spans)
}

type StageEntry = (
    String,
    Vec<u8>,
    String,
    String,
    Vec<(usize, usize)>,
    bool,
    bool,
    Option<(String, String)>,
);

fn stage_all_hunks(
    hunks: &[HunkSpec],
    canon_root: &Path,
    check_sigs: bool,
    dry_run: bool,
) -> Result<Vec<StagedFile>, String> {
    let mut order: Vec<PathBuf> = Vec::new();
    let mut files: BTreeMap<PathBuf, StageEntry> = BTreeMap::new();
    let mut grouped_ranges: BTreeMap<PathBuf, Vec<&HunkSpec>> = BTreeMap::new();
    let mut anchor_hunks: Vec<(PathBuf, &HunkSpec)> = Vec::new();
    for hunk in hunks {
        if hunk.range.is_none() && hunk.old.is_empty() {
            return Err(format!("hunk '{}' has empty 'old' anchor", hunk.path));
        }
        let (canon, rel) = resolve_target_in_root(&hunk.path, hunk.strip_ab_prefix, canon_root)?;
        if !files.contains_key(&canon) {
            let orig_bytes =
                fs::read(&canon).map_err(|e| format!("cannot read '{}': {e}", hunk.path))?;
            let orig_text = String::from_utf8(orig_bytes.clone())
                .map_err(|_| format!("'{}' is not valid UTF-8 text", hunk.path))?;
            let cur_text = orig_text.clone();
            order.push(canon.clone());
            files.insert(
                canon.clone(),
                (
                    rel,
                    orig_bytes,
                    orig_text,
                    cur_text,
                    Vec::new(),
                    true,
                    false,
                    None,
                ),
            );
        }
        if hunk.range.is_some() {
            grouped_ranges.entry(canon).or_default().push(hunk);
        } else {
            anchor_hunks.push((canon, hunk));
        }
    }

    for (canon, r_hunks) in grouped_ranges {
        let (rel, orig_bytes, orig_text, cur_text, spans, all_already, _, dry_hash) =
            files.get_mut(&canon).unwrap();
        let (next_text, r_spans, r_already, r_dry) =
            apply_range_hunks_on_file(rel, orig_bytes, orig_text, &r_hunks, dry_run)?;
        *cur_text = next_text;
        spans.extend(r_spans);
        *all_already &= r_already;
        if let Some(dh) = r_dry {
            *dry_hash = Some(dh);
        }
    }

    for (canon, hunk) in anchor_hunks {
        let (rel, orig_bytes, _, cur_text, spans, all_already, indent_norm, dry_hash) =
            files.get_mut(&canon).unwrap();
        if hunk.old == APPEND_EOF_SENTINEL {
            let eol = if cur_text.contains("\r\n") {
                "\r\n"
            } else {
                "\n"
            };
            let app_n = normalize_hunk_eol(cur_text, &hunk.new);
            let app_trimmed = app_n.trim_end_matches(['\r', '\n']);
            if !app_trimmed.is_empty()
                && cur_text
                    .trim_end_matches(['\r', '\n'])
                    .ends_with(app_trimmed)
            {
                let total = cur_text.lines().count().max(1);
                let app_cnt = app_trimmed.lines().count().max(1);
                spans.push((total.saturating_sub(app_cnt - 1).max(1), total));
                continue;
            }
            *all_already = false;
            if cur_text.is_empty() {
                let mut next = app_trimmed.to_owned();
                next.push_str(eol);
                let end_line = next.lines().count().max(1);
                *cur_text = next;
                spans.push((1, end_line));
            } else {
                let had_trailing_nl = cur_text.ends_with('\n');
                if !had_trailing_nl {
                    cur_text.push_str(eol);
                }
                let start_line = cur_text.matches('\n').count() + 1;
                cur_text.push_str(app_trimmed);
                if had_trailing_nl || hunk.new.ends_with('\n') {
                    cur_text.push_str(eol);
                }
                let end_line = cur_text
                    .trim_end_matches(['\r', '\n'])
                    .matches('\n')
                    .count()
                    + 1;
                spans.push((start_line, end_line.max(start_line)));
            }
            continue;
        }
        if let Some(exp) = &hunk.expected_sha16 {
            let got_sha16 = sha256_hex16(orig_bytes);
            let old_norm = normalize_hunk_eol(cur_text, &hunk.old);
            let old_lines: Vec<String> = old_norm.lines().map(str::to_owned).collect();
            let got_rhash = range_hash(&old_lines);
            if let Some(dh) = check_hunk_hash(rel, exp, &got_sha16, &got_rhash, dry_run)? {
                *dry_hash = Some(dh);
            }
        }
        let old_n = normalize_hunk_eol(cur_text, &hunk.old);
        let new_n = normalize_hunk_eol(cur_text, &hunk.new);
        let matches: Vec<usize> = cur_text.match_indices(&old_n).map(|(i, _)| i).collect();
        if hunk.replace_all && !matches.is_empty() {
            *all_already = false;
            let (next_text, a_spans) = apply_anchor_replace_all(cur_text, &old_n, &new_n, &matches);
            *cur_text = next_text;
            spans.extend(a_spans);
            continue;
        }
        let chosen_pos = if matches.len() == 1 {
            Some(matches[0])
        } else if matches.len() > 1
            && let Some(hl) = hunk.hint_line
        {
            let mut scored: Vec<(usize, usize)> = matches
                .iter()
                .map(|&off| {
                    let ln = cur_text[..off].matches('\n').count() + 1;
                    (ln.abs_diff(hl), off)
                })
                .collect();
            scored.sort_by_key(|x| x.0);
            if scored[0].0 <= 3 && scored[1].0 >= scored[0].0 + 10 {
                Some(scored[0].1)
            } else {
                None
            }
        } else {
            None
        };
        let chosen = if let Some(pos) = chosen_pos {
            Some((
                pos,
                pos + old_n.len(),
                new_n.clone(),
                old_n.matches('\n').count(),
                false,
                false,
            ))
        } else if !hunk.replace_all && hunk.expected_sha16.is_none() && matches.is_empty() {
            if let Some((w_start, w_end, rep_text)) =
                try_unique_trimmed_cas(&canon, rel, cur_text, &old_n, &new_n)?
            {
                let old_nl = cur_text[w_start..w_end].matches('\n').count();
                let already = cur_text[w_start..w_end] == rep_text;
                Some((w_start, w_end, rep_text, old_nl, already, true))
            } else if let Some((w_start, w_end, rep_text)) =
                try_unique_nonblank_trimmed_cas(&canon, cur_text, &old_n, &new_n)
            {
                let old_nl = cur_text[w_start..w_end].matches('\n').count();
                let already = cur_text[w_start..w_end] == rep_text;
                Some((w_start, w_end, rep_text, old_nl, already, true))
            } else {
                None
            }
        } else {
            None
        };
        let Some((pos, rep_end, rep_text, old_nl, noop, used_indent_norm)) = chosen else {
            if matches.is_empty() {
                if !new_n.is_empty() {
                    let new_hits: Vec<usize> =
                        cur_text.match_indices(&new_n).map(|(i, _)| i).collect();
                    let replay_off = if new_hits.len() == 1 {
                        Some(new_hits[0])
                    } else if let Some(hl) = hunk.hint_line {
                        new_hits.into_iter().find(|&off| {
                            let ln = cur_text[..off].matches('\n').count() + 1;
                            ln.abs_diff(hl) <= 30
                        })
                    } else {
                        None
                    };
                    if let Some(off) = replay_off {
                        let start_line = cur_text[..off].matches('\n').count() + 1;
                        let end_line = start_line + new_n.matches('\n').count();
                        spans.push((start_line, end_line));
                        continue;
                    }
                }
                let (near_msg, inferred_hl) = nearest_line_with_index(cur_text, &hunk.old);
                return Err(format!(
                    "hunk '{rel}' failed CAS ({near_msg}{})",
                    actual_lines_hint(cur_text, hunk.hint_line.or(inferred_hl))
                ));
            }
            let lines: Vec<String> = matches
                .iter()
                .take(5)
                .map(|&off| format!("L{}", cur_text[..off].matches('\n').count() + 1))
                .collect();
            return Err(format!(
                "hunk '{rel}' matched {} times ({}); make 'old' unique or pass --all",
                matches.len(),
                lines.join(",")
            ));
        };
        let start_line = cur_text[..pos].matches('\n').count() + 1;
        let end_line = start_line + rep_text.matches('\n').count();
        if noop {
            spans.push((start_line, end_line));
            continue;
        }
        *all_already = false;
        *indent_norm |= used_indent_norm;
        let line_delta = rep_text.matches('\n').count() as isize - old_nl as isize;
        if line_delta != 0 {
            for (s_lo, s_hi) in spans.iter_mut() {
                if *s_lo > start_line {
                    *s_lo = s_lo.saturating_add_signed(line_delta).max(1);
                    *s_hi = s_hi.saturating_add_signed(line_delta).max(*s_lo);
                }
            }
        }
        cur_text.replace_range(pos..rep_end, &rep_text);
        spans.push((start_line, end_line));
    }
    Ok(order
        .into_iter()
        .map(|canon| {
            let (
                rel,
                orig_bytes,
                orig_text,
                new_text,
                spans,
                already_applied,
                indent_normalized,
                dry_hash,
            ) = files.remove(&canon).unwrap();
            let changed = if check_sigs && !already_applied {
                let (old_l, _, _) = split_file_lines(&orig_text);
                let (new_l, _, _) = split_file_lines(&new_text);
                detect_signature_changes(&old_l, &new_l, 1, old_l.len().max(1), new_l.len())
            } else {
                Vec::new()
            };
            StagedFile {
                canon,
                rel,
                orig_bytes,
                new_text,
                new_spans: spans,
                changed,
                already_applied,
                indent_normalized,
                dry_hash,
            }
        })
        .collect())
}

fn build_old_new_hunks(opts: &PatchOpts, canon_root: &Path) -> Result<Vec<HunkSpec>, String> {
    let fallback;
    let groups: &[AnchorGroup] = if opts.anchor_groups.is_empty() {
        fallback = [AnchorGroup {
            files: opts.target_files.clone(),
            old: opts.old.clone().unwrap_or_default(),
            new: opts.new_text.clone().unwrap_or_default(),
            replace_all: opts.replace_all,
        }];
        &fallback
    } else {
        &opts.anchor_groups
    };
    let mut hunks = Vec::new();
    for grp in groups {
        let mut seen = BTreeSet::new();
        for raw in &grp.files {
            let (canon, _) = resolve_target_in_root(raw, false, canon_root)?;
            if seen.insert(canon) {
                hunks.push(HunkSpec {
                    path: raw.clone(),
                    old: grp.old.clone(),
                    new: grp.new.clone(),
                    expected_sha16: None,
                    hint_line: None,
                    strip_ab_prefix: false,
                    range: None,
                    replace_all: grp.replace_all,
                });
            }
        }
    }
    Ok(hunks)
}

fn record_fused_session_dedup(staged: &[StagedFile], rc: i32, rolled_back: bool) {
    if !crate::session_dedup::has_active_session() {
        return;
    }
    for s in staged {
        if rolled_back || rc != 0 {
            crate::session_dedup::invalidate_path(&s.canon);
        } else {
            let total = s.new_text.lines().count().max(1);
            crate::session_dedup::record_edit(&s.canon, 1, total, &s.new_text);
        }
    }
}

fn execute_staged_transaction(
    opts: &PatchOpts,
    hunks: &[HunkSpec],
    canon_root: &Path,
    spec_file_canons: &BTreeSet<PathBuf>,
    out: &mut impl Write,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    if let Some(v) = &opts.verify {
        let _ = crate::patch_verify::detect_verify_cmd(canon_root, v.as_deref())?;
    }
    let check_enabled = !opts.no_check && !patch_check_disabled();
    let staged = stage_all_hunks(hunks, canon_root, check_enabled, opts.dry_run)?;
    let pre_images: Vec<(PathBuf, Vec<u8>)> = staged
        .iter()
        .map(|s| (s.canon.clone(), s.orig_bytes.clone()))
        .collect();
    let files: Vec<String> = staged.iter().map(|s| s.rel.clone()).collect();
    let staged_by_canon: BTreeMap<&Path, &StagedFile> =
        staged.iter().map(|s| (s.canon.as_path(), s)).collect();
    let all_already_applied = !staged.is_empty()
        && staged
            .iter()
            .all(|s| s.already_applied && s.orig_bytes == s.new_text.as_bytes());
    if !opts.dry_run && !all_already_applied {
        atomic_write_batch(staged.iter().map(|s| {
            (
                s.canon.as_path(),
                s.orig_bytes.as_slice(),
                s.new_text.as_bytes(),
            )
        }))?;
    }
    let mut changed = Vec::new();
    let mut callers = Vec::new();
    let mut seen_callers = BTreeSet::new();
    for s in &staged {
        changed.extend(s.changed.clone());
        if check_enabled && !s.changed.is_empty() {
            let lo = s.new_spans.iter().map(|p| p.0).min().unwrap_or(1);
            let hi = s.new_spans.iter().map(|p| p.1).max().unwrap_or(1);
            for hit in check_callers(
                Some(canon_root),
                opts.no_wait,
                &s.canon,
                (lo, hi),
                &s.changed,
                shared_client,
                tried_connect,
            ) {
                let in_staged_or_spec = spec_file_canons.contains(&hit.canon)
                    || staged_by_canon.contains_key(hit.canon.as_path());
                if !in_staged_or_spec && seen_callers.insert((hit.path.clone(), hit.line)) {
                    callers.push(hit);
                    if callers.len() >= MAX_CALLER_HITS as usize {
                        break;
                    }
                }
            }
        }
    }
    if check_enabled && !changed.is_empty() && callers.len() < MAX_CALLER_HITS as usize {
        let syms: Vec<&str> = changed.iter().take(3).map(|c| c.sym.as_str()).collect();
        for sf in &staged {
            if spec_file_canons.contains(&sf.canon) {
                continue;
            }
            let ext = sf.canon.extension().and_then(|s| s.to_str()).unwrap_or("");
            let (raw_lines, _, _) = split_file_lines(&sf.new_text);
            let masked_lines = crate::blast::mask_code_lines(&raw_lines, ext);
            for (idx, line) in raw_lines.iter().enumerate() {
                let ln = (idx + 1) as u64;
                if sf
                    .new_spans
                    .iter()
                    .any(|&(a, b)| (a as u64..=b as u64).contains(&ln))
                {
                    continue;
                }
                let code_masked = masked_lines.get(idx).map_or(line.as_str(), String::as_str);
                if !syms.iter().any(|s| contains_ident_token(code_masked, s)) {
                    continue;
                }
                if syms.iter().any(|s| {
                    contains_ident_token(code_masked, s)
                        && is_definition_or_import_line(code_masked, s)
                }) {
                    continue;
                }
                if seen_callers.insert((sf.rel.clone(), ln)) {
                    callers.push(CallerHit {
                        canon: sf.canon.clone(),
                        path: sf.rel.clone(),
                        line: ln,
                        text: format::agent_clean(line.trim()),
                    });
                    if callers.len() >= MAX_CALLER_HITS as usize {
                        break;
                    }
                }
            }
            if callers.len() >= MAX_CALLER_HITS as usize {
                break;
            }
        }
    }
    let warnings = format_warnings(&changed, &callers);
    let any_indent_norm = staged.iter().any(|s| s.indent_normalized);
    if opts.verify.is_some() && !opts.dry_run {
        let mut vbuf = Vec::with_capacity(512);
        let rc = crate::patch_verify::run_verify_step_and_report(
            crate::patch_verify::VerifyContext {
                opts,
                scope: canon_root,
                files: &files,
                pre_images: &pre_images,
                changed: &changed,
                callers: &callers,
                warnings: &warnings,
            },
            &mut vbuf,
            shared_client,
            tried_connect,
        )?;
        let rolled = vbuf.windows(15).any(|w| w == b"rolled_back=true")
            || vbuf.windows(18).any(|w| w == b"\"rolled_back\":true");
        if !all_already_applied {
            record_fused_session_dedup(&staged, rc, rolled);
        }
        if any_indent_norm && !rolled {
            if opts.agent && opts.toon && !opts.json {
                out.write_all(&vbuf).map_err(|e| e.to_string())?;
                writeln!(out, "# cas indent_normalized").map_err(|e| e.to_string())?;
            } else if let Ok(mut v) = serde_json::from_slice::<Value>(&vbuf) {
                v["cas"] = "indent_normalized".into();
                serde_json::to_writer(&mut *out, &v).map_err(|e| e.to_string())?;
                out.write_all(b"\n").map_err(|e| e.to_string())?;
            } else {
                out.write_all(&vbuf).map_err(|e| e.to_string())?;
            }
        } else {
            out.write_all(&vbuf).map_err(|e| e.to_string())?;
        }
        out.flush().map_err(|e| e.to_string())?;
        return Ok(rc);
    }
    if !opts.dry_run && !all_already_applied {
        record_fused_session_dedup(&staged, 0, false);
    }
    let written_count = if all_already_applied { 0 } else { files.len() };
    let dry_hashes: Vec<(&str, &str, &str)> = staged
        .iter()
        .filter_map(|s| {
            s.dry_hash
                .as_ref()
                .map(|(rh, sh)| (s.rel.as_str(), rh.as_str(), sh.as_str()))
        })
        .collect();
    let written_receipts: Vec<(String, String, String, usize, Option<String>)> =
        if !opts.dry_run && !all_already_applied && (1..=5).contains(&staged.len()) {
            staged
                .iter()
                .filter(|s| !classify_sensitive_file(&s.canon))
                .map(|s| {
                    let (new_lines, _, _) = split_file_lines(&s.new_text);
                    let hash8 = range_hash(&new_lines);
                    let total_lines = new_lines.len();
                    let mut span_parts: Vec<String> = s
                        .new_spans
                        .iter()
                        .take(4)
                        .map(|&(a, b)| {
                            if a == b {
                                format!("L{a}")
                            } else {
                                format!("L{a}-L{b}")
                            }
                        })
                        .collect();
                    if s.new_spans.len() > 4 {
                        span_parts.push(format!("+{}", s.new_spans.len() - 4));
                    }
                    let (clean_rel, _) = sanitize_line(&s.rel);
                    let pkg = nearest_cargo_package(&s.canon, canon_root);
                    (
                        clean_rel.into_owned(),
                        hash8,
                        span_parts.join(","),
                        total_lines,
                        pkg,
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
    if opts.agent && opts.toon && !opts.json {
        writeln!(
            out,
            "# patch_spec files_written={written_count} callers={} warnings={}{}{}{}",
            callers.len(),
            warnings.len(),
            if any_indent_norm {
                " cas=indent_normalized"
            } else {
                ""
            },
            if all_already_applied {
                " already-applied"
            } else {
                ""
            },
            if opts.dry_run { " dry_run" } else { "" }
        )
        .map_err(|e| e.to_string())?;
        if !written_receipts.is_empty() {
            let items: Vec<String> = written_receipts
                .iter()
                .map(|(rel, h8, spans, total, pkg)| {
                    let mut entry = if spans.is_empty() {
                        format!("{rel}@{h8} lines={total}")
                    } else {
                        format!("{rel}@{h8} {spans} lines={total}")
                    };
                    if let Some(pkg) = pkg {
                        entry.push_str(" pkg=");
                        entry.push_str(pkg);
                    }
                    entry
                })
                .collect();
            writeln!(out, "# written: {}", items.join(", ")).map_err(|e| e.to_string())?;
        }
        for (rel, rh, sh) in &dry_hashes {
            let (clean_rel, _) = sanitize_line(rel);
            writeln!(out, "# hash {clean_rel} @{rh} sha16={sh}").map_err(|e| e.to_string())?;
        }
        write_toon_callers(out, &callers, &warnings).map_err(|e| e.to_string())?;
        writeln!(out, "# end").map_err(|e| e.to_string())?;
    } else {
        let mut val = json!({
            "ok": true,
            "files_written": written_count,
            "files": files,
            "already_applied": all_already_applied,
            "dry_run": opts.dry_run,
            "callers_clean": callers.is_empty(),
            "changed": changed.iter().map(changed_json).collect::<Vec<_>>(),
            "callers": callers.iter().map(|c| json!([c.path, c.line, c.text])).collect::<Vec<_>>(),
            "warnings": warnings,
        });
        if !written_receipts.is_empty() {
            val["written"] = Value::Array(
                written_receipts
                    .iter()
                    .map(|(rel, h8, spans, total, pkg)| {
                        let mut item = json!({
                            "path": rel,
                            "hash": h8,
                            "spans": spans,
                            "lines": total,
                        });
                        if let Some(pkg) = pkg {
                            item["pkg"] = Value::String(pkg.clone());
                        }
                        item
                    })
                    .collect(),
            );
        }
        if any_indent_norm {
            val["cas"] = "indent_normalized".into();
        }
        if !dry_hashes.is_empty() {
            val["hashes"] = Value::Array(
                dry_hashes
                    .iter()
                    .map(|(r, rh, sh)| json!({"path": r, "range_hash": rh, "sha16": sh}))
                    .collect(),
            );
        }
        serde_json::to_writer(&mut *out, &val).map_err(|e| e.to_string())?;
        out.write_all(b"\n").map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(0)
}

fn parse_cargo_package_name(raw: &str) -> Option<String> {
    let mut in_package = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            let hdr = trimmed.split('#').next().unwrap_or("").trim();
            in_package = hdr == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if k.trim() != "name" {
            continue;
        }
        let v = v.trim();
        let name = if let Some(rest) = v.strip_prefix('"') {
            rest.split_once('"').map(|(n, _)| n)
        } else if let Some(rest) = v.strip_prefix('\'') {
            rest.split_once('\'').map(|(n, _)| n)
        } else {
            None
        }?;
        if !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Some(name.to_owned());
        }
    }
    None
}

fn nearest_cargo_package(canon_file: &Path, canon_root: &Path) -> Option<String> {
    if !canon_file
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
    {
        return None;
    }
    let mut cur = canon_file.parent()?;
    for _ in 0..4 {
        if !cur.starts_with(canon_root) {
            break;
        }
        let manifest = cur.join("Cargo.toml");
        if let Ok(meta) = fs::metadata(&manifest)
            && meta.is_file()
            && meta.len() <= 262_144
            && let Ok(raw) = fs::read_to_string(&manifest)
            && let Some(pkg) = parse_cargo_package_name(&raw)
        {
            return Some(pkg);
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    None
}

fn single_patch_path_checked(opts: &PatchOpts, canon_root: &Path) -> Result<String, String> {
    if Path::new(&opts.raw_path)
        .components()
        .any(|c| c == Component::ParentDir)
    {
        return Err(format!("path '{}' escapes workspace root", opts.raw_path));
    }
    if is_forbidden_secret_path(Path::new(&opts.raw_path)) {
        return Err(format!(
            "refusing to read or patch secret file: {}",
            opts.raw_path
        ));
    }
    let abs = opts.path.to_string_lossy().into_owned();
    let (canon, _) = resolve_target_in_root(&abs, false, canon_root)?;
    Ok(canon.to_string_lossy().into_owned())
}

fn resolve_fused_root(clauses: &[PatchOpts], cwd: &Path) -> Result<PathBuf, String> {
    let cwd_canon = crate::canonical_dir_at(cwd, ".")?;
    let mut explicit_roots: Vec<&PathBuf> =
        clauses.iter().filter_map(|c| c.root.as_ref()).collect();
    explicit_roots.sort();
    explicit_roots.dedup();
    if explicit_roots.len() == 1 {
        let r = explicit_roots[0];
        if r == &cwd_canon {
            return Ok(cwd_canon);
        }
        return Ok(r.clone());
    }
    if explicit_roots.len() > 1 {
        let mut all_under_cwd = true;
        for c in clauses {
            if !c.raw_path.is_empty()
                && let Ok(canon) = fs::canonicalize(&c.path).map(client::strip_verbatim_prefix)
                && !canon.starts_with(&cwd_canon)
            {
                all_under_cwd = false;
            }
        }
        if all_under_cwd && explicit_roots.iter().all(|r| r.starts_with(&cwd_canon)) {
            return Ok(cwd_canon);
        }
        return Err("conflicting -d/--root directories across fused + patch clauses".into());
    }
    if let Some(first) = clauses.iter().find(|c| !c.raw_path.is_empty())
        && let Ok(first_canon) = fs::canonicalize(&first.path).map(client::strip_verbatim_prefix)
    {
        let scope = resolve_patch_scope(&first_canon, None);
        let covers_all = clauses.iter().filter(|c| !c.raw_path.is_empty()).all(|c| {
            fs::canonicalize(&c.path)
                .map(client::strip_verbatim_prefix)
                .is_ok_and(|p| p.starts_with(&scope))
        });
        if covers_all {
            return Ok(scope);
        }
    }
    Ok(cwd_canon)
}

pub(crate) fn run_fused_patch_clauses(
    clauses: Vec<PatchOpts>,
    cwd: &Path,
    out: &mut impl Write,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    if clauses.is_empty() {
        return Ok(0);
    }
    if clauses.len() == 1 {
        return run_patch_with_client(
            "hyp",
            clauses.into_iter().next().unwrap(),
            out,
            shared_client,
            tried_connect,
        );
    }
    let mut merged_verify: Option<Option<String>> = None;
    for c in &clauses {
        if let Some(v) = &c.verify {
            match (&merged_verify, v) {
                (Some(Some(prev)), Some(cur)) if prev != cur => {
                    return Err(format!(
                        "conflicting --verify commands across fused + patch clauses ('{prev}' vs '{cur}')"
                    ));
                }
                (Some(Some(_)), None) => {}
                _ => merged_verify = Some(v.clone()),
            }
        }
    }
    let canon_root = resolve_fused_root(&clauses, cwd)?;
    let dry_run = clauses.iter().any(|c| c.dry_run);
    let rollback_on_fail = clauses.iter().any(|c| c.rollback_on_fail);
    let no_check = clauses.iter().any(|c| c.no_check);
    let no_wait = clauses.iter().any(|c| c.no_wait);
    let json = clauses.iter().any(|c| c.json);
    let agent = clauses.iter().any(|c| c.agent);
    let auto_agent = clauses.iter().all(|c| c.auto_agent);
    let toon = !json && (clauses.last().is_some_and(|c| c.toon) || clauses.iter().any(|c| c.toon));

    let mut all_hunks = Vec::new();
    let mut spec_file_canons = BTreeSet::new();
    for c in &clauses {
        if !c.anchor_groups.is_empty() || c.old.is_some() {
            all_hunks.extend(build_old_new_hunks(c, &canon_root)?);
        } else if c.spec.is_some() || c.apply {
            let (raw, sc) = load_spec_raw(c).map_err(|e| crate::with_subcmd_usage("patch", e))?;
            if let Some(p) = sc {
                spec_file_canons.insert(p);
            }
            all_hunks.extend(parse_hunks(&raw).map_err(|e| crate::with_subcmd_usage("patch", e))?);
        } else if !c.raw_path.is_empty() {
            let target = single_patch_path_checked(c, &canon_root)?;
            let rep_text = match &c.content {
                Some(txt) => txt.clone(),
                None if dry_run => {
                    let raw = fs::read_to_string(&target)
                        .map_err(|e| format!("cannot read '{}': {e}", c.raw_path))?;
                    let (lines, _, _) = split_file_lines(&raw);
                    if c.start_line > lines.len() || c.end_line > lines.len() {
                        return Err(format!(
                            "line range {}-{} out of bounds for '{}' ({} lines)",
                            c.start_line,
                            c.end_line,
                            c.raw_path,
                            lines.len()
                        ));
                    }
                    lines[c.start_line - 1..c.end_line].join("\n")
                }
                None => {
                    return Err(crate::with_subcmd_usage(
                        "patch",
                        "missing replacement content (pass --content TEXT or pipe stdin)".into(),
                    ));
                }
            };
            all_hunks.push(HunkSpec {
                path: target,
                old: String::new(),
                new: rep_text,
                expected_sha16: c.expected_hash.clone(),
                hint_line: Some(c.start_line),
                strip_ab_prefix: false,
                range: Some((c.start_line, c.end_line)),
                replace_all: false,
            });
        }
    }

    let merged_opts = PatchOpts {
        raw_path: String::new(),
        path: PathBuf::new(),
        start_line: 0,
        end_line: 0,
        expected_hash: None,
        content: None,
        old: None,
        new_text: None,
        target_files: Vec::new(),
        replace_all: false,
        anchor_groups: Vec::new(),
        spec: None,
        apply: false,
        verify: merged_verify,
        rollback_on_fail,
        root: Some(canon_root.clone()),
        dry_run,
        no_check,
        no_wait,
        json,
        agent,
        auto_agent,
        toon,
    };

    if all_hunks.is_empty() && merged_opts.verify.is_some() && !merged_opts.dry_run {
        return crate::patch_verify::run_verify_step_and_report(
            crate::patch_verify::VerifyContext {
                opts: &merged_opts,
                scope: &canon_root,
                files: &[],
                pre_images: &[],
                changed: &[],
                callers: &[],
                warnings: &[],
            },
            out,
            shared_client,
            tried_connect,
        );
    }

    execute_staged_transaction(
        &merged_opts,
        &all_hunks,
        &canon_root,
        &spec_file_canons,
        out,
        shared_client,
        tried_connect,
    )
}

fn run_spec_with_client(
    opts: PatchOpts,
    out: &mut impl Write,
    shared_client: &mut Option<client::HelperClient>,
    tried_connect: &mut bool,
) -> Result<i32, String> {
    let canon_root = match &opts.root {
        Some(r) => r.clone(),
        None => crate::canonical_dir(".")?,
    };
    if opts.old.is_none()
        && opts.anchor_groups.is_empty()
        && opts.spec.is_none()
        && !opts.apply
        && opts.verify.is_some()
        && !opts.dry_run
        && (crate::is_headless_eval() || io::stdin().is_terminal())
    {
        return crate::patch_verify::run_verify_step_and_report(
            crate::patch_verify::VerifyContext {
                opts: &opts,
                scope: &canon_root,
                files: &[],
                pre_images: &[],
                changed: &[],
                callers: &[],
                warnings: &[],
            },
            out,
            shared_client,
            tried_connect,
        );
    }
    let mut spec_file_canons = BTreeSet::new();
    let hunks = if !opts.anchor_groups.is_empty() || opts.old.is_some() {
        build_old_new_hunks(&opts, &canon_root)?
    } else {
        let (raw, spec_canon) =
            load_spec_raw(&opts).map_err(|e| crate::with_subcmd_usage("patch", e))?;
        if let Some(p) = spec_canon {
            spec_file_canons.insert(p);
        }
        parse_hunks(&raw).map_err(|e| crate::with_subcmd_usage("patch", e))?
    };
    execute_staged_transaction(
        &opts,
        &hunks,
        &canon_root,
        &spec_file_canons,
        out,
        shared_client,
        tried_connect,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_range_hash_and_colon_targets() {
        assert_eq!(parse_range_spec("10-15").unwrap(), (10, 15, None));
        assert_eq!(
            parse_range_spec("42-48@A3F9C0").unwrap(),
            (42, 48, Some("a3f9c0".into()))
        );
        assert_eq!(
            parse_range_spec("7@abcd").unwrap(),
            (7, 7, Some("abcd".into()))
        );
        assert!(parse_range_spec("0-2").is_err());
        assert!(parse_range_spec("5-3").is_err());
        assert!(parse_range_spec("1-2@abc").is_err());
        assert!(parse_range_spec("1-2@zzzz").is_err());
        assert_eq!(
            split_colon_target("src/lib.rs:10-12@a3f9"),
            Some(("src/lib.rs", "10-12@a3f9"))
        );
        assert_eq!(split_colon_target("C:\\foo.rs"), None);
    }

    #[test]
    fn blocks_secret_and_env_paths() {
        for bad in [
            ".env",
            ".env.local",
            ".env.production",
            "keys/prod.pem",
            "id_rsa",
            ".ssh/config",
            "aws_credentials.json",
            "my-secret.txt",
        ] {
            assert!(is_forbidden_secret_path(Path::new(bad)), "{bad}");
        }
        for ok in [".env.example", "src/auth.rs", "src/keyboard.rs"] {
            assert!(!is_forbidden_secret_path(Path::new(ok)), "{ok}");
        }
    }

    #[test]
    fn detects_rust_python_ts_and_go_signature_arity_changes() {
        let old = vec![
            "pub fn verify(tok: &str, strict: bool) -> bool {".to_owned(),
            "    !tok.is_empty() && strict".to_owned(),
            "}".to_owned(),
        ];
        let new = vec![
            "pub fn verify(tok: &str, strict: bool, max_age: u64) -> bool {".to_owned(),
            "    !tok.is_empty() && strict && max_age > 0".to_owned(),
            "}".to_owned(),
        ];
        let diff = detect_signature_changes(&old, &new, 1, 1, 1);
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].sym, "verify");
        assert_eq!(diff[0].reason, "arity");
        assert_eq!((diff[0].old_arity, diff[0].new_arity), (Some(2), Some(3)));

        // Editing only the body must produce zero signature warnings.
        let body_new = vec![
            "pub fn verify(tok: &str, strict: bool) -> bool {".to_owned(),
            "    !tok.is_empty()".to_owned(),
            "}".to_owned(),
        ];
        assert!(detect_signature_changes(&old, &body_new, 2, 2, 1).is_empty());

        // Multi-line Python signature with nested defaults/annotations.
        let py_old = vec![
            "def dispatch(req: dict[str, int],".to_owned(),
            "             retries: int = 2):".to_owned(),
            "    pass".to_owned(),
        ];
        let py_new = vec![
            "def dispatch(req: dict[str, int],".to_owned(),
            "             retries: int = 2,".to_owned(),
            "             dry_run: bool = False):".to_owned(),
            "    pass".to_owned(),
        ];
        let py_diff = detect_signature_changes(&py_old, &py_new, 1, 2, 3);
        assert_eq!(py_diff.len(), 1);
        assert_eq!(py_diff[0].sym, "dispatch");
        assert_eq!(
            (py_diff[0].old_arity, py_diff[0].new_arity),
            (Some(2), Some(3))
        );

        // Go method receiver ignored in arity count.
        let go_old = vec!["func (s *Server) Handle(ctx Context) error {".to_owned()];
        let go_new = vec!["func (s *Server) Handle(ctx Context, id string) error {".to_owned()];
        let go_diff = detect_signature_changes(&go_old, &go_new, 1, 1, 1);
        assert_eq!(go_diff.len(), 1);
        assert_eq!(go_diff[0].sym, "Handle");
        assert_eq!(
            (go_diff[0].old_arity, go_diff[0].new_arity),
            (Some(1), Some(2))
        );
    }

    #[test]
    fn transient_system_boundary_recognizes_roots_and_temp_dirs() {
        let tmp = client::strip_verbatim_prefix(env::temp_dir());
        assert!(is_transient_system_boundary(&tmp));
        if let Some(root) = tmp.ancestors().last() {
            assert!(is_transient_system_boundary(root));
        }
    }

    #[test]
    fn parses_nearest_cargo_package_name_only_under_package_section() {
        let virtual_ws = "[workspace]\nmembers = [\"crates/*\"]\n";
        assert_eq!(parse_cargo_package_name(virtual_ws), None);

        let crate_toml = concat!(
            "# comment\n",
            "[[bin]]\n",
            "name = \"not-the-pkg\"\n",
            "[package] # header comment\n",
            "version = \"0.1.0\"\n",
            "name = \"hyperdrive-linux\" # inline\n",
            "[dependencies]\n",
            "name = \"dep-name\"\n",
        );
        assert_eq!(
            parse_cargo_package_name(crate_toml).as_deref(),
            Some("hyperdrive-linux")
        );
    }
}
