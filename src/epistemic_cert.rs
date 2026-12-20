//! Accounting-grade epistemic completeness and negative-proof certificates (`EXP-W18-2`).
//!
//! Attaches compact, verifiable scope-accounting metadata to agent `hyp g` replies so LLMs know
//! whether a search covered 100% of indexed scope without truncation or cap drops, eliminating
//! skeptical `--no-trigram` and raw-grep verification turns.
//!
//! Hard soundness invariants:
//! - NEVER stamp `"exact": true` if `trunc`/`truncated`, `!scan_complete`, `cov != "complete"`,
//!   `sr`/`scope_reason` is set, `offset > 0`, `total_matching_files > shown_files`,
//!   `hidden_matching_files_hint > 0`, `hidden_matches > 0`, `hidden_branch_hits` is non-empty,
//!   or `ci_matches > 0`.
//! - NEVER stamp `"verified_zero": true` unless `m == 0`, `f` is empty, `exact` holds, AND
//!   hidden dotfiles were checked (`-.`, dot-scope, single-file scope, or Stage-C zero-hit probe
//!   completed with 0 hidden matches).
//! - Opt-out via `HYP_NO_CERT=1` for clean single-binary A/B ablation (internal `"_acct"` plumbing
//!   is always stripped regardless of `HYP_NO_CERT`).

use crate::grep::{GrepOpts, Output, agent_line_number, reply_has_matches};
use crate::path_contains_dot_component;
use crate::tier0::REDACTED;
use serde_json::Value;
use std::env;
use std::path::Path;

/// Environment variable that disables epistemic certificate stamping (`1` = off).
pub const ENV_NO_CERT: &str = "HYP_NO_CERT";

/// Internal IPC/Tier-0 accounting envelope stripped before stdout serialization.
pub(crate) const INTERNAL_ACCT_KEY: &str = "_acct";

/// Context passed from `run_grep` into `epistemic_cert::stamp`.
#[derive(Debug, Clone, Copy, Default)]
pub struct CertContext {
    /// True when `zero_hit_rescue` Stage C ran a complete `-.` probe and confirmed 0 hidden hits.
    pub hidden_probed_zero: bool,
    /// True when the reply came from a direct Tier 0 filesystem walk instead of the helper index.
    pub used_tier0: bool,
}

/// Extracted scope-accounting counters from `_acct` (or legacy reply fields).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Accounting {
    pub scanned: Option<u64>,
    pub candidates: Option<u64>,
    pub trigram_pruned: u64,
    pub scope_files: Option<u64>,
    pub filtered_artifacts: u64,
    pub skipped_hidden: u64,
    pub scan_complete: bool,
    pub trigram_used: bool,
    pub from_index: bool,
    pub hidden_probed_zero: bool,
}

/// Returns `true` unless `HYP_NO_CERT=1` is set in the environment.
pub fn is_enabled() -> bool {
    !env::var_os(ENV_NO_CERT).is_some_and(|v| v == "1")
}

/// Strips internal `_acct` plumbing from `reply` (safe to call whether or not certs are enabled).
pub fn strip_internal(reply: &mut Value) {
    if let Some(obj) = reply.as_object_mut() {
        obj.remove(INTERNAL_ACCT_KEY);
    }
}

/// Stamps accounting-grade epistemic completeness and negative-proof fields onto an agent `reply`.
///
/// Must run AFTER `zero_hit_rescue`, `branch_quota`, `sym_fusion`, `xray_context`,
/// `skeleton_map::window_agent_long_lines`, and `compound::apply_grep_agent_transforms`, and
/// BEFORE `add_hidden_hint` (which removes `hidden_matching_files_hint`).
pub fn stamp(reply: &mut Value, opts: &GrepOpts, scope: &Path, ctx: CertContext) {
    if !opts.agent {
        strip_internal(reply);
        return;
    }
    if !is_enabled() {
        strip_internal(reply);
        return;
    }
    stamp_always(reply, opts, scope, ctx);
}

/// Unconditional implementation (used by `stamp` and deterministic unit tests regardless of env).
pub(crate) fn stamp_always(reply: &mut Value, opts: &GrepOpts, scope: &Path, ctx: CertContext) {
    let acct = extract_accounting(reply, ctx.used_tier0);
    let Some(obj) = reply.as_object() else {
        return;
    };

    let trunc = obj.get("trunc").and_then(Value::as_bool) == Some(true)
        || obj.get("truncated").and_then(Value::as_bool) == Some(true);
    let cov_incomplete = obj
        .get("cov")
        .and_then(Value::as_str)
        .is_some_and(|c| c != "complete")
        || obj
            .get("coverage")
            .and_then(Value::as_str)
            .is_some_and(|c| c != "complete");
    let scope_unverified = obj.get("sr").and_then(Value::as_str).is_some()
        || obj.get("scope_reason").and_then(Value::as_str).is_some()
        || obj.get("scope_verified").and_then(Value::as_bool) == Some(false);
    let offset = opts.offset.unwrap_or(0);

    let f_omitted = obj.get("f_omitted").and_then(Value::as_bool) == Some(true);
    let shown_files = obj
        .get("f")
        .and_then(Value::as_array)
        .map_or(0u64, |a| a.len() as u64);
    let imports_omitted = obj
        .get("imports_omitted")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let comments_omitted = obj
        .get("comments_omitted")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total_matching_files = obj
        .get("total_matching_files")
        .and_then(Value::as_u64)
        .unwrap_or(shown_files);
    let files_capped = !f_omitted
        && total_matching_files
            > shown_files
                .saturating_add(imports_omitted)
                .saturating_add(comments_omitted);
    let shown_ratio = files_capped.then_some((shown_files, total_matching_files));

    let hidden_hint = obj
        .get("hidden_matching_files_hint")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let hidden_matches = obj
        .get("hidden_matches")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let hidden_branch_hits: u64 = obj
        .get("hidden_branch_hits")
        .and_then(Value::as_object)
        .map_or(0, |m| m.values().filter_map(Value::as_u64).sum());
    let hidden_omitted = hidden_hint.max(hidden_matches).max(hidden_branch_hits);
    let ci_omitted = obj.get("ci_matches").and_then(Value::as_u64).unwrap_or(0) > 0;

    let hidden_shown_complete =
        obj.get("hidden_complete").and_then(Value::as_bool) == Some(true) && hidden_omitted > 0;
    let max_cols = opts.max_columns.unwrap_or(160) as usize;
    let (per_file_capped, altered_lines, redacted_files) =
        inspect_shown_tuples(obj, opts.output, max_cols);

    // When `-c` collapsed `f` (`f_omitted`), display-only truncation does not invalidate exact
    // totals as long as the full pre-cap scan completed without hitting candidate/time limits.
    let effective_trunc =
        trunc && !(opts.output == Output::Count && f_omitted && acct.scan_complete);

    let is_exact = !effective_trunc
        && acct.scan_complete
        && !cov_incomplete
        && !scope_unverified
        && offset == 0
        && !files_capped
        && hidden_omitted == 0
        && !ci_omitted;

    let m = obj.get("m").and_then(Value::as_u64).unwrap_or(0);
    let has_matches = reply_has_matches(reply, true);
    let hidden_included = opts.hidden || path_contains_dot_component(scope) || scope.is_file();
    let hidden_checked = hidden_included || ctx.hidden_probed_zero;
    let is_verified_zero = m == 0 && !has_matches && is_exact && hidden_checked;
    let prewarmed_hid_zero = !hidden_included
        && !ctx.hidden_probed_zero
        && hidden_omitted == 0
        && acct.hidden_probed_zero;

    let mut caps: Vec<&'static str> = Vec::new();
    if offset > 0 {
        caps.push("offset");
    }
    if effective_trunc {
        caps.push("trunc");
    }
    if !acct.scan_complete {
        caps.push("timeout");
    }
    if cov_incomplete {
        caps.push("cov");
    }
    if scope_unverified {
        caps.push("scope");
    }
    if files_capped {
        caps.push("files");
    }
    if per_file_capped {
        caps.push("per_file");
    }
    if ci_omitted {
        caps.push("ci");
    }
    if reply.get("helper_mismatch").and_then(Value::as_bool) == Some(true) {
        caps.push("helper_mismatch");
    }

    let show_artifact_count = m == 0 && !opts.include_artifacts && acct.filtered_artifacts > 0;

    let cert_str = build_cert_string(
        &acct,
        opts.include_artifacts,
        show_artifact_count,
        hidden_included,
        ctx.hidden_probed_zero,
        prewarmed_hid_zero,
        hidden_shown_complete,
        hidden_omitted,
        &caps,
        shown_ratio,
        redacted_files,
        altered_lines,
    );

    if let Some(obj_mut) = reply.as_object_mut() {
        if is_exact {
            obj_mut.insert("exact".into(), true.into());
        } else {
            obj_mut.remove("exact");
        }
        if is_verified_zero {
            obj_mut.insert("verified_zero".into(), true.into());
        } else {
            obj_mut.remove("verified_zero");
        }
        if prewarmed_hid_zero {
            obj_mut.insert("hid".into(), 0u64.into());
        } else {
            obj_mut.remove("hid");
        }
        if show_artifact_count {
            obj_mut.insert("filtered_artifacts".into(), acct.filtered_artifacts.into());
        } else {
            obj_mut.remove("filtered_artifacts");
        }
        obj_mut.insert("cert".into(), cert_str.into());
    }
}

/// Formats compact, deduplicated inline certificate tokens for TOON line-1 headers (`EXP-W19-1`).
///
/// Drops fields already conveyed on line 1 (`exact`, `verified_zero`, `imports_omitted`),
/// `fullscan=...` on `exact` replies (prevents LLM false skepticism when trigram pruning narrows
/// `fullscan` below `scanned`), and redundant clean defaults (`indexed=N` when identical to
/// `scanned=N/N`, `artifacts=out`, `caps=none`, `altered=0`) while preserving lossless
/// `parse_toon_grep` round-trip.
pub fn format_inline_toon_cert(reply: &Value) -> Option<String> {
    let cert = reply.get("cert").and_then(Value::as_str)?;
    let is_exact = reply.get("exact").and_then(Value::as_bool) == Some(true);
    let mut scanned_total: Option<&str> = None;
    let mut parts: Vec<&str> = Vec::new();
    for tok in cert.split_whitespace() {
        if let Some(rest) = tok.strip_prefix("scanned=") {
            if let Some((a, b)) = rest.split_once('/')
                && a == b
            {
                scanned_total = Some(a);
            }
            parts.push(tok);
            continue;
        }
        if let Some(idx) = tok.strip_prefix("indexed=") {
            if scanned_total == Some(idx) {
                continue;
            }
            parts.push(tok);
            continue;
        }
        if is_exact && tok.starts_with("fullscan=") {
            continue;
        }
        if matches!(tok, "artifacts=out" | "caps=none" | "altered=0") {
            continue;
        }
        parts.push(tok);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

/// Formats an accounting-grade `# cert ...` header line for plain-text / `TOON-Sigil` codecs.
///
/// Appends `definitions=D other_mentions=M` (or `imports_omitted=K`) when present from
/// downstream symbol-bucketing modules (`sym_fusion`).
pub fn format_toon_cert(reply: &Value) -> Option<String> {
    let cert = reply.get("cert").and_then(Value::as_str)?;
    let mut line = format!("# cert {cert}");
    if let Some(defs) = reply.get("definitions").and_then(Value::as_u64) {
        line.push_str(&format!(" definitions={defs}"));
    }
    if let Some(other) = reply.get("other_mentions").and_then(Value::as_u64) {
        line.push_str(&format!(" other_mentions={other}"));
    } else if let Some(imp) = reply.get("imports_omitted").and_then(Value::as_u64)
        && imp > 0
    {
        line.push_str(&format!(" imports_omitted={imp}"));
    }
    if reply.get("verified_zero").and_then(Value::as_bool) == Some(true) {
        line.push_str(" verified_zero");
    }
    Some(line)
}

fn extract_accounting(reply: &mut Value, used_tier0: bool) -> Accounting {
    let raw_acct = reply
        .as_object_mut()
        .and_then(|obj| obj.remove(INTERNAL_ACCT_KEY));
    let is_tier0 = used_tier0 || reply["tier0"].as_bool() == Some(true);

    if let Some(a) = raw_acct {
        let scanned = a["scanned"].as_u64();
        let candidates = a["candidates"].as_u64();
        let trigram_pruned = a["trigram_pruned"].as_u64().unwrap_or(0);
        let scope_files = match (candidates, scanned) {
            (Some(c), Some(s)) => Some(c.max(s).saturating_add(trigram_pruned)),
            (Some(c), None) => Some(c.saturating_add(trigram_pruned)),
            (None, Some(s)) => Some(s.saturating_add(trigram_pruned)),
            (None, None) => None,
        };
        let filtered_artifacts = a["filtered_artifacts"].as_u64().unwrap_or(0);
        let skipped_hidden = a["skipped_hidden"].as_u64().unwrap_or(0);
        let scan_complete = a["scan_complete"].as_bool().unwrap_or(true);
        let trigram_used = a["trigram_used"].as_bool().unwrap_or(trigram_pruned > 0);
        let hidden_probed_zero = a["hidden_probed_zero"].as_bool().unwrap_or(false);
        return Accounting {
            scanned,
            candidates,
            trigram_pruned,
            scope_files,
            filtered_artifacts,
            skipped_hidden,
            scan_complete,
            trigram_used,
            from_index: !is_tier0,
            hidden_probed_zero,
        };
    }

    // Legacy fallback (older helper or synthetic reply without `_acct`).
    let stats = &reply["stats"];
    let scanned = stats["files_searched"]
        .as_u64()
        .or_else(|| reply["scanned"].as_u64());
    let candidates = stats["candidates"]
        .as_u64()
        .or_else(|| reply["candidates"].as_u64());
    let trigram_pruned = stats["trigram_pruned"]
        .as_u64()
        .or_else(|| reply["trigram_pruned"].as_u64())
        .unwrap_or(0);
    let scope_files =
        stats["scope_files_indexed"]
            .as_u64()
            .or_else(|| match (candidates, scanned) {
                (Some(c), Some(s)) => Some(c.max(s).saturating_add(trigram_pruned)),
                (Some(c), None) => Some(c.saturating_add(trigram_pruned)),
                (None, Some(s)) => Some(s.saturating_add(trigram_pruned)),
                (None, None) => None,
            });
    let filtered_artifacts = stats["filtered_artifacts"]
        .as_u64()
        .or_else(|| reply["filtered_artifacts"].as_u64())
        .unwrap_or_else(|| {
            reply["skipped_folders"].as_u64().unwrap_or(0) + reply["rejected"].as_u64().unwrap_or(0)
        });
    let skipped_hidden = reply["hidden_name_skipped"].as_u64().unwrap_or(0)
        + reply["skipped_hidden"].as_u64().unwrap_or(0);
    let scan_complete = reply["scan_complete"]
        .as_bool()
        .or_else(|| stats["exact"].as_bool())
        .unwrap_or(true);
    let trigram_used = reply["trigram_used"]
        .as_bool()
        .unwrap_or(trigram_pruned > 0);

    Accounting {
        scanned,
        candidates,
        trigram_pruned,
        scope_files,
        filtered_artifacts,
        skipped_hidden,
        scan_complete,
        trigram_used,
        from_index: !is_tier0,
        hidden_probed_zero: false,
    }
}

/// Inspects emitted `f` (and Stage C `hidden_files`) tuples to detect per-file match capping,
/// altered (clipped / escaped outside comments) lines, and redacted secret files separately.
fn inspect_shown_tuples(
    obj: &serde_json::Map<String, Value>,
    output: Output,
    max_cols: usize,
) -> (bool, u64, u64) {
    if output != Output::Matches {
        return (false, 0, 0);
    }
    let mut per_file_capped = false;
    let mut altered = 0u64;
    let mut redacted_files = 0u64;
    let clip_floor = max_cols.saturating_sub(3);

    for (key, check_cap) in [("f", true), ("hidden_files", false)] {
        let Some(tuples) = obj.get(key).and_then(Value::as_array) else {
            continue;
        };
        for tuple in tuples {
            let Some(parts) = tuple.as_array().filter(|p| p.len() == 3) else {
                continue;
            };
            let match_count = parts[1].as_u64().unwrap_or(0);
            let Some(lines) = parts[2].as_array() else {
                continue;
            };
            let mut redacted = false;
            let mut shown_matches = 0u64;
            for entry in lines {
                let Some(s) = entry.as_str() else {
                    continue;
                };
                if s == REDACTED {
                    redacted = true;
                    continue;
                }
                if let Some((_, is_match)) = agent_line_number(s)
                    && is_match
                {
                    shown_matches += 1;
                }
                let body = s
                    .split_once(':')
                    .or_else(|| s.split_once('-'))
                    .map_or(s, |(_, t)| t);
                if body_code_altered(body, clip_floor) {
                    altered += 1;
                }
            }
            if redacted {
                redacted_files += 1;
            }
            if check_cap && !redacted && match_count > shown_matches {
                per_file_capped = true;
            }
        }
    }
    (per_file_capped, altered, redacted_files)
}

/// Extracts non-comment, non-whitespace-stripped code tokens (preserving quoted strings) so
/// `/*...*/` or comment-only truncation never falsely triggers `altered`.
fn extract_non_comment_code(body: &str) -> String {
    let b = body.as_bytes();
    let mut out = String::with_capacity(body.len());
    let mut i = 0usize;
    let mut quote: Option<(u8, bool)> = None;
    while i < b.len() {
        let ch = b[i];
        if let Some((q, esc)) = quote {
            out.push(ch as char);
            if esc {
                quote = Some((q, false));
            } else if ch == b'\\' {
                quote = Some((q, true));
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == b'"' || ch == b'`' {
            quote = Some((ch, false));
            out.push(ch as char);
            i += 1;
            continue;
        }
        if ch == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut depth = 1usize;
            while i < b.len() && depth > 0 {
                if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        if ch == b'/' && b.get(i + 1) == Some(&b'/') {
            break;
        }
        if ch == b'#'
            && (i == 0 || b[i - 1].is_ascii_whitespace())
            && !b.get(i + 1).is_some_and(|&n| n == b'[' || n == b'!')
        {
            break;
        }
        if let Some(rest) = body.get(i..)
            && let Some(c) = rest.chars().next()
        {
            out.push(c);
            i += c.len_utf8();
            continue;
        }
        i += 1;
    }
    out
}

fn body_code_altered(body: &str, clip_floor: usize) -> bool {
    let code_only = extract_non_comment_code(body);
    let code_trimmed = code_only.trim();
    if code_trimmed.is_empty() {
        return false;
    }
    let body_chars = body.chars().count();
    let code_chars = code_trimmed.chars().count();
    let edge_ellipsis = code_trimmed.starts_with("...") || code_trimmed.ends_with("...");
    let clipped = (edge_ellipsis && (body_chars >= clip_floor || code_chars >= clip_floor))
        || code_trimmed.contains(" ... ");
    clipped || contains_hex_control_escape(code_trimmed)
}

fn contains_hex_control_escape(text: &str) -> bool {
    let b = text.as_bytes();
    let mut i = 0;
    while i + 3 < b.len() {
        if b[i] == b'\\'
            && b[i + 1] == b'x'
            && matches!(b[i + 2], b'0' | b'1' | b'7')
            && b[i + 3].is_ascii_hexdigit()
        {
            return true;
        }
        i += 1;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn build_cert_string(
    acct: &Accounting,
    include_artifacts: bool,
    show_artifact_count: bool,
    hidden_included: bool,
    hidden_probed_zero: bool,
    prewarmed_hid_zero: bool,
    hidden_shown_complete: bool,
    hidden_omitted: u64,
    caps: &[&str],
    shown_ratio: Option<(u64, u64)>,
    redacted_files: u64,
    altered_lines: u64,
) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(8);
    if let Some(scope_files) = acct.scope_files {
        let fullscan = acct.scanned.unwrap_or(scope_files);
        if acct.scan_complete {
            parts.push(format!("scanned={scope_files}/{scope_files}"));
        } else {
            parts.push(format!("scanned={fullscan}/{scope_files}+"));
        }
        if acct.from_index {
            parts.push(format!("indexed={scope_files} fullscan={fullscan}"));
        }
    }
    if hidden_included {
        parts.push("hidden=in".into());
    } else if hidden_probed_zero {
        parts.push("hidden=in(+0)".into());
    } else if prewarmed_hid_zero {
        parts.push("hid=0".into());
    } else if hidden_shown_complete {
        parts.push(format!("hidden=shown({hidden_omitted})"));
    } else if hidden_omitted > 0 {
        parts.push(format!("hidden=out(+{hidden_omitted}match)"));
    } else if acct.skipped_hidden > 0 {
        parts.push(format!("hidden=out(+{})", acct.skipped_hidden));
    } else {
        parts.push("hidden=out".into());
    }
    if include_artifacts {
        parts.push("artifacts=in".into());
    } else if show_artifact_count && acct.filtered_artifacts > 0 {
        parts.push(format!("artifacts=out(+{})", acct.filtered_artifacts));
    } else {
        parts.push("artifacts=out".into());
    }
    if caps.is_empty() {
        parts.push("caps=none".into());
    } else {
        parts.push(format!("caps={}", caps.join(",")));
    }
    if let Some((shown, total)) = shown_ratio {
        parts.push(format!("shown={shown}/{total}"));
    }
    if redacted_files > 0 {
        parts.push(format!("redacted={redacted_files}"));
    }
    parts.push(format!("altered={altered_lines}"));
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grep::parse_grep_args;
    use serde_json::json;

    fn parse(list: &[&str]) -> GrepOpts {
        let argv: Vec<String> = list.iter().map(|s| (*s).to_owned()).collect();
        parse_grep_args(&argv).unwrap().expect("opts")
    }

    #[test]
    fn exhaustive_soundness_matrix_never_emits_false_exact_or_verified_zero() {
        let scope = Path::new("/repo");
        // Test all 2^10 = 1024 combinations of completeness blockers.
        for mask in 0u32..(1 << 10) {
            let trunc = (mask & (1 << 0)) != 0;
            let scan_incomplete = (mask & (1 << 1)) != 0;
            let cov_partial = (mask & (1 << 2)) != 0;
            let scope_reason = (mask & (1 << 3)) != 0;
            let offset_nonzero = (mask & (1 << 4)) != 0;
            let files_capped = (mask & (1 << 5)) != 0;
            let hidden_hint = (mask & (1 << 6)) != 0;
            let hidden_matches = (mask & (1 << 7)) != 0;
            let hidden_branch = (mask & (1 << 8)) != 0;
            let ci_matches = (mask & (1 << 9)) != 0;

            let mut opts = parse(&["-a", "-.", "needle"]);
            if offset_nonzero {
                opts.offset = Some(1);
            }

            // Case A: non-empty match reply.
            let mut hit_reply = json!({
                "b": "/repo",
                "m": if files_capped { 2 } else { 1 },
                "total_matching_files": if files_capped { 2 } else { 1 },
                "us": 5,
                "f": [["a.rs", 1, ["1:needle"]]],
                "_acct": {
                    "scanned": 10,
                    "candidates": 10,
                    "trigram_pruned": 90,
                    "filtered_artifacts": 4,
                    "skipped_hidden": 0,
                    "scan_complete": !scan_incomplete,
                    "trigram_used": true,
                }
            });
            if trunc {
                hit_reply["trunc"] = true.into();
            }
            if cov_partial {
                hit_reply["cov"] = "partial".into();
            }
            if scope_reason {
                hit_reply["sr"] = "outside_root".into();
            }
            if hidden_hint {
                hit_reply["hidden_matching_files_hint"] = 1.into();
            }
            if hidden_matches {
                hit_reply["hidden_matches"] = 1.into();
            }
            if hidden_branch {
                hit_reply["hidden_branch_hits"] = json!({"LEGACY": 1});
            }
            if ci_matches {
                hit_reply["ci_matches"] = 25.into();
            }

            stamp_always(&mut hit_reply, &opts, scope, CertContext::default());
            assert!(hit_reply.get(INTERNAL_ACCT_KEY).is_none());
            if mask == 0 {
                assert_eq!(hit_reply["exact"], true);
                assert!(hit_reply.get("verified_zero").is_none());
                // `m > 0` omits `filtered_artifacts` / `(+K)` to avoid LLM salience traps.
                assert!(hit_reply.get("filtered_artifacts").is_none());
                let cert = hit_reply["cert"].as_str().unwrap();
                assert!(cert.contains("scanned=100/100"), "{cert}");
                assert!(cert.contains("indexed=100 fullscan=10"), "{cert}");
                assert!(cert.contains("artifacts=out"), "{cert}");
                assert!(!cert.contains("artifacts=out(+"), "{cert}");
                assert!(cert.contains("caps=none"), "{cert}");
            } else {
                assert!(
                    hit_reply.get("exact").is_none(),
                    "false exact for mask={mask:#b}: {hit_reply}"
                );
                assert!(
                    hit_reply.get("verified_zero").is_none(),
                    "false verified_zero for mask={mask:#b}: {hit_reply}"
                );
            }

            // Case B: zero-hit reply (ignoring files_capped which requires >0 matches).
            if !files_capped {
                let mut zero_reply = json!({
                    "b": "/repo",
                    "m": 0,
                    "total_matching_files": 0,
                    "us": 4,
                    "f": [],
                    "_acct": {
                        "scanned": 0,
                        "candidates": 0,
                        "trigram_pruned": 500,
                        "filtered_artifacts": 0,
                        "skipped_hidden": 0,
                        "scan_complete": !scan_incomplete,
                        "trigram_used": true,
                    }
                });
                if trunc {
                    zero_reply["trunc"] = true.into();
                }
                if cov_partial {
                    zero_reply["cov"] = "stale".into();
                }
                if scope_reason {
                    zero_reply["sr"] = "scope_excluded".into();
                }
                if hidden_hint {
                    zero_reply["hidden_matching_files_hint"] = 2.into();
                }
                if hidden_matches {
                    zero_reply["hidden_matches"] = 2.into();
                }
                if hidden_branch {
                    zero_reply["hidden_branch_hits"] = json!({"B": 1});
                }
                if ci_matches {
                    zero_reply["ci_matches"] = 30.into();
                }
                stamp_always(&mut zero_reply, &opts, scope, CertContext::default());
                if mask == 0 {
                    assert_eq!(zero_reply["exact"], true);
                    assert_eq!(zero_reply["verified_zero"], true);
                } else {
                    assert!(
                        zero_reply.get("exact").is_none(),
                        "false zero exact for mask={mask:#b}: {zero_reply}"
                    );
                    assert!(
                        zero_reply.get("verified_zero").is_none(),
                        "false verified_zero for mask={mask:#b}: {zero_reply}"
                    );
                }
            }
        }
    }

    #[test]
    fn verified_zero_requires_hidden_check_or_stage_c_zero_proof() {
        let scope = Path::new("/repo");
        let opts = parse(&["-a", "GhostSymbol"]);
        let base_zero = || {
            json!({
                "b": "/repo",
                "m": 0,
                "total_matching_files": 0,
                "us": 3,
                "f": [],
                "_acct": {
                    "scanned": 0,
                    "candidates": 0,
                    "trigram_pruned": 1000,
                    "filtered_artifacts": 12,
                    "skipped_hidden": 3,
                    "scan_complete": true,
                    "trigram_used": true,
                }
            })
        };

        // Without `-.` and without Stage C proof: visible search is exact, but NOT verified_zero.
        let mut r1 = base_zero();
        stamp_always(
            &mut r1,
            &opts,
            scope,
            CertContext {
                hidden_probed_zero: false,
                used_tier0: false,
            },
        );
        assert_eq!(r1["exact"], true);
        assert!(r1.get("verified_zero").is_none(), "{r1}");
        assert!(r1["cert"].as_str().unwrap().contains("hidden=out(+3)"));

        // With Stage C hidden probe confirming 0 hidden hits: verified_zero IS stamped.
        let mut r2 = base_zero();
        stamp_always(
            &mut r2,
            &opts,
            scope,
            CertContext {
                hidden_probed_zero: true,
                used_tier0: false,
            },
        );
        assert_eq!(r2["exact"], true);
        assert_eq!(r2["verified_zero"], true);
        assert!(r2["cert"].as_str().unwrap().contains("hidden=in(+0)"));
        let toon = format_toon_cert(&r2).unwrap();
        assert!(
            toon.starts_with("# cert scanned=1000/1000 indexed=1000 fullscan=0"),
            "{toon}"
        );
        assert!(toon.ends_with(" verified_zero"), "{toon}");
    }

    #[test]
    fn per_file_cap_and_altered_lines_are_honestly_reported() {
        let scope = Path::new("/repo");
        let opts = parse(&["-a", "needle"]);
        let long_clip = format!("1:{}...", "x".repeat(157));
        let mut reply = json!({
            "b": "/repo",
            "m": 6,
            "total_matching_files": 2,
            "us": 9,
            "f": [
                ["a.rs", 5, [long_clip, "2:needle two"]],
                [".env", 1, [REDACTED]]
            ],
            "_acct": {
                "scanned": 2,
                "candidates": 2,
                "trigram_pruned": 0,
                "filtered_artifacts": 0,
                "skipped_hidden": 0,
                "scan_complete": true,
                "trigram_used": false,
            }
        });
        stamp_always(
            &mut reply,
            &opts,
            scope,
            CertContext {
                hidden_probed_zero: false,
                used_tier0: true,
            },
        );
        let cert = reply["cert"].as_str().unwrap();
        assert!(cert.contains("caps=per_file"), "{cert}");
        assert!(cert.contains("redacted=1"), "{cert}");
        assert!(cert.contains("altered=1"), "{cert}");
        assert!(
            !cert.contains("indexed="),
            "tier0 must not claim indexed=: {cert}"
        );
    }

    #[test]
    fn inline_toon_cert_omits_fullscan_only_when_exact() {
        let exact_reply = json!({
            "exact": true,
            "cert": "scanned=49918/49918 indexed=49918 fullscan=1 hid=0 artifacts=out caps=none altered=0"
        });
        assert_eq!(
            format_inline_toon_cert(&exact_reply).as_deref(),
            Some("scanned=49918/49918 hid=0")
        );

        let partial_reply = json!({
            "cert": "scanned=100/500 indexed=500 fullscan=10 hidden=out artifacts=out caps=per_file altered=1"
        });
        assert_eq!(
            format_inline_toon_cert(&partial_reply).as_deref(),
            Some("scanned=100/500 indexed=500 fullscan=10 hidden=out caps=per_file altered=1")
        );
    }

    #[test]
    fn toon_cert_appends_sym_fusion_counts_when_present() {
        let v = json!({
            "cert": "scanned=50000/50000 indexed=50000 fullscan=4 hidden=out artifacts=out(+80) caps=none altered=0",
            "definitions": 1,
            "other_mentions": 220
        });
        assert_eq!(
            format_toon_cert(&v).unwrap(),
            "# cert scanned=50000/50000 indexed=50000 fullscan=4 hidden=out artifacts=out(+80) caps=none altered=0 definitions=1 other_mentions=220"
        );
    }

    #[test]
    fn comment_only_clipping_and_comment_escapes_do_not_trigger_altered() {
        let scope = Path::new("/repo");
        let opts = parse(&["-a", "verify_quantum_checkpoint"]);
        let lead_comment = "/*...*/ verify_quantum_checkpoint(&root, 0xD1B54A32D192ED03);";
        let tail_comment = format!(
            "verify_quantum_checkpoint(&root); // {}",
            "long trailing note ".repeat(9)
        ) + "...";
        let comment_hex = "/* \\x1b[31m */ verify_quantum_checkpoint(&root);";
        let mut reply = json!({
            "b": "/repo",
            "m": 3,
            "total_matching_files": 1,
            "us": 5,
            "f": [["a.rs", 3, [
                format!("1:{lead_comment}"),
                format!("2:{tail_comment}"),
                format!("3:{comment_hex}"),
            ]]],
            "_acct": {
                "scanned": 1,
                "candidates": 1,
                "trigram_pruned": 0,
                "filtered_artifacts": 0,
                "skipped_hidden": 0,
                "scan_complete": true,
                "trigram_used": false,
            }
        });
        stamp_always(
            &mut reply,
            &opts,
            scope,
            CertContext {
                hidden_probed_zero: false,
                used_tier0: true,
            },
        );
        let cert = reply["cert"].as_str().unwrap();
        assert!(
            cert.contains("altered=0"),
            "comment-only elision must stay altered=0: {cert}"
        );
    }

    #[test]
    fn exact_conserves_shown_plus_imports_and_comments_omitted() {
        let scope = Path::new("/repo");
        let opts = parse(&["-a", "ShardLeaseCoordinator"]);
        let mut reply = json!({
            "b": "/repo",
            "m": 397,
            "total_matching_files": 221,
            "definitions": 1,
            "imports_omitted": 156,
            "comments_omitted": 62,
            "us": 4,
            "f": [
                ["crates/storage/src/lease_coordinator.rs", 1, ["6:pub struct ShardLeaseCoordinator {"]],
                ["crates/transport/src/unit.py", 1, ["1:// See ShardLeaseCoordinator"]],
                ["crates/merkle/src/imp.rs", 1, ["1:use crate::storage::ShardLeaseCoordinator;"]],
            ],
            "_acct": {
                "scanned": 221,
                "candidates": 221,
                "trigram_pruned": 49696,
                "filtered_artifacts": 0,
                "skipped_hidden": 0,
                "scan_complete": true,
                "trigram_used": true,
            }
        });
        stamp_always(
            &mut reply,
            &opts,
            scope,
            CertContext {
                hidden_probed_zero: false,
                used_tier0: false,
            },
        );
        assert_eq!(reply["exact"], true, "{reply}");
        let cert = reply["cert"].as_str().unwrap();
        assert!(cert.contains("caps=none"), "{cert}");
        assert!(!cert.contains("shown="), "{cert}");

        // If 1 file is genuinely missing (`3 + 156 + 61 = 220 < 221`), exact MUST be false!
        let mut short = json!({
            "b": "/repo",
            "m": 397,
            "total_matching_files": 221,
            "imports_omitted": 156,
            "comments_omitted": 61,
            "us": 4,
            "f": [
                ["crates/storage/src/lease_coordinator.rs", 1, ["6:pub struct ShardLeaseCoordinator {"]],
                ["crates/transport/src/unit.py", 1, ["1:// See ShardLeaseCoordinator"]],
                ["crates/merkle/src/imp.rs", 1, ["1:use crate::storage::ShardLeaseCoordinator;"]],
            ],
            "_acct": {
                "scanned": 221,
                "candidates": 221,
                "trigram_pruned": 49696,
                "filtered_artifacts": 0,
                "skipped_hidden": 0,
                "scan_complete": true,
                "trigram_used": true,
            }
        });
        stamp_always(
            &mut short,
            &opts,
            scope,
            CertContext {
                hidden_probed_zero: false,
                used_tier0: false,
            },
        );
        assert!(short.get("exact").is_none(), "{short}");
        assert!(
            short["cert"].as_str().unwrap().contains("caps=files"),
            "{short}"
        );
    }
}
