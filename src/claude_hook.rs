//! Native `< 2 ms` Claude Code `PreToolUse` (`Grep|Glob`) -> TOON X-Ray hook (`hyp --claude-hook`).
//!
//! Reads Claude Code's `PreToolUse` JSON payload on `stdin`, executes the equivalent Hyperdrive
//! `grep` or `files` query in-process over `hyperdrive-helper` (with automatic Tier-0 fallback)
//! using Wave 37 Column-0 X-Ray TOON formatting, and emits `hookSpecificOutput` JSON on `stdout`.
//! Any unsupported/exotic invocation (multiline regex, non-zero offset, path-wildcard globs, or
//! non-`Grep`/`Glob` tools) gracefully writes `{}` and exits `0` so built-in tools run untouched.

use crate::{EvalFormat, client, eval_cli_query_with_client, grep, savings};
use serde_json::{Map, Value, json};
use std::env;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const MAX_HOOK_STDIN_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ClaudeHookMode {
    /// Short-circuit built-in `Grep`/`Glob` (`permissionDecision: "deny"`) and deliver full TOON
    /// X-Ray directly inside `permissionDecisionReason` (`0` `rg` subprocess spawned).
    #[default]
    Deny,
    /// Allow built-in tool with `updatedInput.head_limit = 1` + full TOON in `additionalContext`.
    Context,
    /// Emit both top-level `"decision": "block"` + `hookSpecificOutput.permissionDecision: "deny"`.
    Block,
}

impl ClaudeHookMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "deny" | "short-circuit" | "xray" => Ok(Self::Deny),
            "context" | "additional-context" | "allow" => Ok(Self::Context),
            "block" => Ok(Self::Block),
            _ => Err(format!(
                "claude-hook: unknown --mode '{raw}'; valid: deny, context, block"
            )),
        }
    }

    pub fn from_env() -> Option<Self> {
        let raw = env::var("HYP_CLAUDE_HOOK_MODE").ok()?;
        Self::parse(&raw).ok()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClaudeHookOpts {
    pub mode: Option<ClaudeHookMode>,
}

impl ClaudeHookOpts {
    pub fn effective_mode(self) -> ClaudeHookMode {
        self.mode
            .or_else(ClaudeHookMode::from_env)
            .unwrap_or_default()
    }
}

pub const CLAUDE_HOOK_HELP: &str = "\
hyp --claude-hook: native <2ms Claude Code PreToolUse (Grep|Glob) -> TOON X-Ray accelerator

USAGE:
  hyp --claude-hook [--mode deny|context|block]

Reads Claude Code PreToolUse hook JSON from stdin for Grep or Glob tool calls, queries
hyperdrive-helper (with Tier-0 fallback) in Wave 37 X-Ray TOON format, and prints
hookSpecificOutput JSON on stdout. Wired automatically by 'hyp --setup --rules' (or
'hyp --setup --claude-hook') and removed cleanly by 'hyp --revert'.

FLAGS:
  --mode MODE        response strategy: deny (default, 0 rg spawn), context, or block
  -h, --help         show this help

ENVIRONMENT:
  HYP_CLAUDE_HOOK_MODE  override default mode (deny, context, or block)";

pub fn parse_claude_hook_args(args: &[String]) -> Result<Option<ClaudeHookOpts>, String> {
    let mut opts = ClaudeHookOpts::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => return Ok(None),
            "--mode" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Err("claude-hook: --mode needs deny|context|block".into());
                };
                opts.mode = Some(ClaudeHookMode::parse(v)?);
            }
            _ if a.starts_with("--mode=") => {
                opts.mode = Some(ClaudeHookMode::parse(&a["--mode=".len()..])?);
            }
            _ => return Err(format!("claude-hook: unknown flag '{a}'")),
        }
        i += 1;
    }
    Ok(Some(opts))
}

fn rg_type_to_exts(rg_type: &str) -> Option<&'static [&'static str]> {
    Some(match rg_type.trim().to_ascii_lowercase().as_str() {
        "rust" | "rs" => &["rs"],
        "py" | "python" => &["py", "pyi"],
        "ts" | "typescript" => &["ts", "tsx", "mts", "cts"],
        "js" | "javascript" => &["js", "jsx", "mjs", "cjs"],
        "go" => &["go"],
        "c" => &["c", "h"],
        "cpp" | "cxx" | "cc" => &["cpp", "hpp", "cc", "hh", "cxx", "hxx"],
        "java" => &["java"],
        "kotlin" | "kt" => &["kt", "kts"],
        "swift" => &["swift"],
        "ruby" | "rb" => &["rb"],
        "php" => &["php"],
        "sh" | "bash" | "zsh" => &["sh", "bash", "zsh"],
        "toml" => &["toml"],
        "json" => &["json", "jsonc"],
        "jsonl" => &["jsonl"],
        "yaml" | "yml" => &["yaml", "yml"],
        "md" | "markdown" => &["md", "mdx"],
        "html" => &["html", "htm"],
        "css" => &["css", "scss"],
        "sql" => &["sql"],
        "xml" => &["xml"],
        "proto" | "protobuf" => &["proto"],
        _ => return None,
    })
}

fn mentions_hidden_dotfile(s: &str) -> bool {
    for seg in s.split(['/', '\\', '|', ' ']) {
        let clean = seg.trim_matches(['*', '?', '"', '\'', '(', ')', '[', ']']);
        if let Some(rest) = clean.strip_prefix('.')
            && !rest.is_empty()
            && !rest.starts_with('.')
            && !rest.starts_with('/')
            && rest
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            // Distinguish hidden files/dirs like `.env`, `.config`, `.claude`, `.github` from
            // bare extension globs like `*.rs` (where `seg` after `*` trim would be `.rs`).
            if !seg.starts_with("*.") {
                return true;
            }
        }
    }
    false
}

/// Maps Claude built-in `Grep` `tool_input` to `hyp --grep` argv (`with_regex` toggles `--regex`).
fn build_grep_argv(input: &Map<String, Value>, with_regex: bool) -> Option<Vec<String>> {
    let pattern = input.get("pattern").and_then(Value::as_str)?;
    if pattern.is_empty() || pattern.contains('\n') || pattern.contains('\r') {
        return None;
    }
    if input.get("multiline").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    if input.get("offset").and_then(Value::as_u64).unwrap_or(0) > 0 {
        return None;
    }
    if input.get("-o").and_then(Value::as_bool) == Some(true) {
        return None;
    }

    let mut argv = vec!["--grep".to_owned()];
    if with_regex {
        argv.push("--regex".to_owned());
    }

    let output_mode = input.get("output_mode").and_then(Value::as_str);
    match output_mode {
        Some("count") => argv.push("-c".to_owned()),
        Some("content") | Some("files_with_matches") | None => {}
        Some(_) => return None,
    }

    if input.get("-i").and_then(Value::as_bool) == Some(true) {
        argv.push("-i".to_owned());
    }

    if output_mode == Some("content") {
        let ctx_c = input
            .get("-C")
            .or_else(|| input.get("context"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let ctx_a = input.get("-A").and_then(Value::as_u64).unwrap_or(0);
        let ctx_b = input.get("-B").and_then(Value::as_u64).unwrap_or(0);
        if ctx_c > 25 || ctx_a > 25 || ctx_b > 25 {
            return None;
        }
        if ctx_c > 0 {
            argv.push("-C".to_owned());
            argv.push(ctx_c.to_string());
        } else {
            if ctx_a > 0 {
                argv.push("-A".to_owned());
                argv.push(ctx_a.to_string());
            }
            if ctx_b > 0 {
                argv.push("-B".to_owned());
                argv.push(ctx_b.to_string());
            }
        }
    }

    if let Some(t) = input
        .get("type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let exts = rg_type_to_exts(t)?;
        for ext in exts {
            argv.push("-e".to_owned());
            argv.push((*ext).to_owned());
        }
    }

    let glob_opt = input
        .get("glob")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(g) = glob_opt {
        argv.push("-g".to_owned());
        argv.push(g.to_owned());
    }

    let path_opt = input
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if mentions_hidden_dotfile(pattern)
        || path_opt.is_some_and(mentions_hidden_dotfile)
        || glob_opt.is_some_and(mentions_hidden_dotfile)
    {
        argv.push("-.".to_owned());
    }

    argv.push("--".to_owned());
    argv.push(pattern.to_owned());
    if let Some(p) = path_opt {
        argv.push(p.to_owned());
    }
    Some(argv)
}

fn expand_single_brace(pat: &str) -> Option<Vec<String>> {
    let Some(open) = pat.find('{') else {
        return Some(vec![pat.to_owned()]);
    };
    let close = pat[open + 1..].find('}')? + open + 1;
    let head = &pat[..open];
    let body = &pat[open + 1..close];
    let tail = &pat[close + 1..];
    if head.contains(['{', '}']) || tail.contains(['{', '}']) || body.contains(['{', '}']) {
        return None;
    }
    let parts: Vec<String> = body
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|alt| format!("{head}{alt}{tail}"))
        .collect();
    if parts.is_empty() { None } else { Some(parts) }
}

/// Maps Claude built-in `Glob` `tool_input` to `hyp --files` argv scoped strictly to `path`/`cwd`.
fn build_glob_argv(input: &Map<String, Value>) -> Option<Vec<String>> {
    let raw_pat = input.get("pattern").and_then(Value::as_str)?.trim();
    if raw_pat.is_empty() || raw_pat.contains('[') {
        return None;
    }

    // Split leading static directory components before any glob metacharacter.
    let norm_pat = raw_pat.replace('\\', "/");
    let mut static_segs = Vec::new();
    let mut rem_segs = Vec::new();
    let mut hit_meta = false;
    for seg in norm_pat.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if !hit_meta && !seg.contains(['*', '?', '{', '}']) {
            static_segs.push(seg);
        } else {
            hit_meta = true;
            rem_segs.push(seg);
        }
    }

    while rem_segs.first().copied() == Some("**") {
        rem_segs.remove(0);
    }
    // If intermediate directory wildcards remain (`crates/*/src/*.rs`), let built-in Glob handle it.
    if rem_segs.len() > 1 {
        return None;
    }
    let leaf = rem_segs.first().copied().unwrap_or("*");
    let expanded = expand_single_brace(leaf)?;

    let mut argv = vec![
        "--files".to_owned(),
        "-t".to_owned(),
        "f".to_owned(),
        "-n".to_owned(),
        "120".to_owned(),
    ];

    let path_opt = input
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if mentions_hidden_dotfile(raw_pat) || path_opt.is_some_and(mentions_hidden_dotfile) {
        argv.push("-.".to_owned());
    }

    let all_pure_exts = expanded.iter().all(|g| {
        g.strip_prefix("*.")
            .is_some_and(|ext| !ext.contains(['*', '?', '.']) && grep::looks_like_ext(ext))
    });
    if all_pure_exts {
        for g in &expanded {
            let ext = &g[2..];
            argv.push("-e".to_owned());
            argv.push(ext.to_owned());
        }
    } else if !(expanded.len() == 1 && expanded[0] == "*") {
        for g in &expanded {
            argv.push("-g".to_owned());
            argv.push(g.clone());
        }
    }

    let mut scope = match path_opt {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from("."),
    };
    for seg in static_segs {
        scope.push(seg);
    }
    argv.push("-d".to_owned());
    argv.push(scope.to_string_lossy().into_owned());
    Some(argv)
}

fn format_hook_reply(
    mode: ClaudeHookMode,
    tool_name: &str,
    orig_input: &Map<String, Value>,
    toon_body: &str,
) -> Value {
    let trimmed = toon_body.trim_end();
    let payload = if trimmed.is_empty() {
        format!(
            "[hyp X-Ray answered {tool_name} directly: 0 matches verified across scope (do NOT re-run {tool_name}/rg)]"
        )
    } else {
        format!(
            "[hyp X-Ray answered {tool_name} directly (exact/eof=full; skip Read when full body shown; do NOT re-run {tool_name}/rg)]:\n{trimmed}"
        )
    };

    match mode {
        ClaudeHookMode::Deny => json!({
            "suppressOutput": true,
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": payload,
            }
        }),
        ClaudeHookMode::Block => json!({
            "suppressOutput": true,
            "decision": "block",
            "reason": payload,
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": payload,
            }
        }),
        ClaudeHookMode::Context => {
            let mut updated = orig_input.clone();
            if tool_name == "Grep" {
                updated.insert("head_limit".into(), json!(1));
                updated.insert("output_mode".into(), json!("files_with_matches"));
            }
            json!({
                "suppressOutput": true,
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "additionalContext": payload,
                    "updatedInput": Value::Object(updated),
                }
            })
        }
    }
}

pub fn eval_hook_json(opts: ClaudeHookOpts, stdin_bytes: &[u8]) -> Value {
    let Ok(req) = serde_json::from_slice::<Value>(stdin_bytes) else {
        return json!({});
    };
    if let Some(ev) = req.get("hook_event_name").and_then(Value::as_str)
        && ev != "PreToolUse"
    {
        return json!({});
    }
    let Some(tool_name) = req.get("tool_name").and_then(Value::as_str) else {
        return json!({});
    };
    if !matches!(tool_name, "Grep" | "Glob") {
        return json!({});
    }
    let Some(tool_input) = req.get("tool_input").and_then(Value::as_object) else {
        return json!({});
    };

    let cwd_buf = req
        .get("cwd")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    if !cwd_buf.is_dir() {
        return json!({});
    }

    // If explicit `path` in `tool_input` does not exist directly nor as a unique workspace subdir,
    // pass through cleanly so Claude receives built-in path feedback without error noise.
    if let Some(raw_p) = tool_input
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !crate::scope_exists_at(&cwd_buf, raw_p)
    {
        return json!({});
    }

    let session_id = req.get("session_id").and_then(Value::as_str);
    let mut shared_client: Option<client::HelperClient> = None;

    let run_query = |argv: &[String], client_slot: &mut Option<client::HelperClient>| {
        savings::with_session_id(session_id, || {
            eval_cli_query_with_client(
                "hyp",
                argv,
                Path::new(&cwd_buf),
                client_slot,
                None,
                EvalFormat::AgentToon,
            )
        })
    };

    let exec_res = match tool_name {
        "Grep" => {
            let Some(argv_rx) = build_grep_argv(tool_input, true) else {
                return json!({});
            };
            match run_query(&argv_rx, &mut shared_client) {
                Ok((rc, bytes)) if rc == 0 || rc == 1 => Ok((rc, bytes)),
                _ => {
                    let Some(argv_auto) = build_grep_argv(tool_input, false) else {
                        return json!({});
                    };
                    run_query(&argv_auto, &mut shared_client)
                }
            }
        }
        "Glob" => {
            let Some(argv_glob) = build_glob_argv(tool_input) else {
                return json!({});
            };
            run_query(&argv_glob, &mut shared_client)
        }
        _ => return json!({}),
    };

    let Ok((rc, out_bytes)) = exec_res else {
        return json!({});
    };
    if rc != 0 && rc != 1 {
        return json!({});
    }

    let toon_text = String::from_utf8_lossy(&out_bytes);
    format_hook_reply(opts.effective_mode(), tool_name, tool_input, &toon_text)
}

pub fn run_claude_hook(opts: ClaudeHookOpts, out: &mut impl Write) -> Result<i32, String> {
    let mut buf = Vec::with_capacity(2048);
    io::stdin()
        .take((MAX_HOOK_STDIN_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    let reply = if buf.is_empty() || buf.len() > MAX_HOOK_STDIN_BYTES {
        json!({})
    } else {
        eval_hook_json(opts, &buf)
    };
    writeln!(out, "{reply}").map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn maps_grep_and_glob_inputs_and_passes_through_unsupported_cases() {
        let g = serde_json::from_value::<Map<String, Value>>(json!({
            "pattern": "Ext4VolumeScan|run_single_pass",
            "path": "crates",
            "type": "rust",
            "-i": true
        }))
        .unwrap();
        let argv = build_grep_argv(&g, true).unwrap();
        assert_eq!(
            argv,
            vec![
                "--grep",
                "--regex",
                "-i",
                "-e",
                "rs",
                "--",
                "Ext4VolumeScan|run_single_pass",
                "crates"
            ]
        );

        let multi = serde_json::from_value::<Map<String, Value>>(json!({
            "pattern": "foo",
            "multiline": true
        }))
        .unwrap();
        assert!(build_grep_argv(&multi, true).is_none());

        let gl = serde_json::from_value::<Map<String, Value>>(json!({
            "pattern": "crates/hyperdrive-ext4/**/*.rs"
        }))
        .unwrap();
        let gl_argv = build_glob_argv(&gl).unwrap();
        assert_eq!(
            gl_argv,
            vec![
                "--files",
                "-t",
                "f",
                "-n",
                "120",
                "-e",
                "rs",
                "-d",
                "./crates/hyperdrive-ext4"
            ]
        );

        let brace = serde_json::from_value::<Map<String, Value>>(json!({
            "pattern": "**/*.{rs,toml}",
            "path": "apps/hd"
        }))
        .unwrap();
        let br_argv = build_glob_argv(&brace).unwrap();
        assert_eq!(
            br_argv,
            vec![
                "--files", "-t", "f", "-n", "120", "-e", "rs", "-e", "toml", "-d", "apps/hd"
            ]
        );

        let mid_wild = serde_json::from_value::<Map<String, Value>>(json!({
            "pattern": "crates/*/src/*.rs"
        }))
        .unwrap();
        assert!(build_glob_argv(&mid_wild).is_none());
    }

    #[test]
    fn end_to_end_eval_hook_json_returns_toon_xray_for_grep_and_passthrough_for_bash() {
        let dir = env::temp_dir().join(format!(
            "hd-claude-hook-ut-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("src/scanner.rs"),
            "pub const EXT4_SUPER_MAGIC: u16 = 0xef53;\npub fn run_single_pass() -> u32 { 42 }\n",
        )
        .unwrap();

        let req = json!({
            "hook_event_name": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {
                "pattern": "EXT4_SUPER_MAGIC|run_single_pass",
                "path": "src",
                "type": "rust"
            }
        });
        let out = eval_hook_json(
            ClaudeHookOpts {
                mode: Some(ClaudeHookMode::Deny),
            },
            &serde_json::to_vec(&req).unwrap(),
        );
        assert_eq!(out["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "deny");
        let reason = out["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap();
        assert!(
            reason.contains("0xef53") && reason.contains("run_single_pass"),
            "{reason}"
        );

        let bash_req = json!({
            "hook_event_name": "PreToolUse",
            "cwd": dir.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": { "command": "cargo test" }
        });
        assert_eq!(
            eval_hook_json(
                ClaudeHookOpts::default(),
                &serde_json::to_vec(&bash_req).unwrap()
            ),
            json!({})
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
