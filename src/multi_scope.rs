//! Unified multi-scope execution and merging for agent `hyp g`, `hyp files`, `hyp find`, and
//! `hyp recent`, plus local Tier-0 fallback for `hyp files` / `recent` with `CACHEDIR.TAG`
//! build-artifact hygiene (`EXP-W27-1`).

use crate::client::{self, HelperClient};
use crate::grep::{self, GrepOpts};
use crate::tier0::{ARTIFACT_FOLDERS, glob_match};
use crate::{DEFAULT_AGENT_ARTIFACTS, SearchOpts, path_contains_dot_component};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

const TIER0_FIND_MAX_ENTRIES: usize = 100_000;
const TIER0_FIND_MAX_DEPTH: usize = 48;
const TIER0_FIND_BUDGET: Duration = Duration::from_secs(3);
const CACHEDIR_SHALLOW_SCAN_CAP: usize = 256;

/// Returns the deepest common directory shared by all `scopes` (treating regular-file scopes as
/// their parent directory). Returns an empty `PathBuf` when scopes share no root component (for
/// example different drive letters on Windows).
pub(crate) fn common_dir_for_scopes(scopes: &[PathBuf]) -> PathBuf {
    let mut dirs = scopes.iter().map(|s| {
        if s.is_file() {
            s.parent().unwrap_or(s.as_path())
        } else {
            s.as_path()
        }
    });
    let Some(first) = dirs.next() else {
        return PathBuf::new();
    };
    let mut common: Vec<Component<'_>> = first.components().collect();
    for dir in dirs {
        let mut keep = 0usize;
        for (a, b) in common.iter().zip(dir.components()) {
            if *a == b {
                keep += 1;
            } else {
                break;
            }
        }
        common.truncate(keep);
        if common.is_empty() {
            break;
        }
    }
    let mut out = PathBuf::new();
    for comp in common {
        out.push(comp.as_os_str());
    }
    out
}

fn clean_path_str(path: &Path) -> String {
    client::strip_verbatim_prefix(path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

fn rel_from_base(full: &Path, base: &Path) -> String {
    if base.as_os_str().is_empty() {
        return clean_path_str(full);
    }
    match full.strip_prefix(base) {
        Ok(rel) if !rel.as_os_str().is_empty() => {
            let s = rel.to_string_lossy().into_owned();
            if cfg!(windows) {
                s.replace('\\', "/")
            } else {
                s
            }
        }
        _ => clean_path_str(full),
    }
}

fn join_base_rel(base: &str, rel: &str) -> PathBuf {
    let rel_path = Path::new(rel);
    if base.is_empty() || rel_path.is_absolute() {
        client::strip_verbatim_prefix(rel_path.to_path_buf())
    } else if rel == "." || rel.is_empty() {
        client::strip_verbatim_prefix(PathBuf::from(base))
    } else {
        client::strip_verbatim_prefix(Path::new(base).join(rel_path))
    }
}

fn coverage_rank(cov: &str) -> u8 {
    match cov {
        "complete" => 0,
        "partial" => 1,
        "building" => 2,
        "stale" => 3,
        "unavailable" => 4,
        _ => 1,
    }
}

fn merge_coverage(current: Option<&str>, next: Option<&str>) -> Option<String> {
    match (current, next) {
        (None, None) => None,
        (Some(a), None) => Some(a.to_owned()),
        (None, Some(b)) => Some(b.to_owned()),
        (Some(a), Some(b)) => {
            if coverage_rank(b) > coverage_rank(a) {
                Some(b.to_owned())
            } else {
                Some(a.to_owned())
            }
        }
    }
}

fn scope_is_subsumed(scopes: &[PathBuf], idx: usize, opts: &GrepOpts) -> bool {
    let target = &scopes[idx];
    for prev in &scopes[..idx] {
        if !prev.is_dir() || prev == target || !target.starts_with(prev) {
            continue;
        }
        let Ok(rel) = target.strip_prefix(prev) else {
            continue;
        };
        let crosses_special = rel.components().any(|c| match c {
            Component::Normal(name) => {
                let s = name.to_string_lossy();
                (!opts.hidden && s.starts_with('.'))
                    || (!opts.include_artifacts
                        && ARTIFACT_FOLDERS.iter().any(|a| a.eq_ignore_ascii_case(&s)))
            }
            _ => false,
        });
        if !crosses_special {
            return true;
        }
    }
    false
}

fn tuple_rel_and_count(tuple: &Value) -> Option<(&str, u64)> {
    if let Some(s) = tuple.as_str() {
        return Some((s, 1));
    }
    let arr = tuple.as_array()?;
    let rel = arr.first()?.as_str()?;
    let cnt = arr.get(1).and_then(Value::as_u64).unwrap_or(1);
    Some((rel, cnt))
}

fn rewrite_tuple_rel(tuple: &mut Value, new_rel: String) {
    match tuple {
        Value::String(s) => *s = new_rel,
        Value::Array(arr) if !arr.is_empty() => {
            arr[0] = Value::String(new_rel);
        }
        _ => {}
    }
}

/// Merges `>= 2` raw per-scope agent grep replies into ONE unified reply rebased at their shared
/// common ancestor directory, deduplicating canonical paths and aggregating `_acct` counters so
/// downstream `branch_quota`, `sym_fusion`, `xray_context`, and `epistemic_cert` see the complete
/// multi-scope picture without duplicate headers or false per-scope diagnostics.
pub(crate) fn merge_agent_grep_replies(
    scopes: &[PathBuf],
    raw_replies: Vec<(Value, bool)>,
    opts: &GrepOpts,
) -> (Value, PathBuf, bool) {
    let common_base = common_dir_for_scopes(scopes);
    let common_base_str = clean_path_str(&common_base);

    let mut seen_files: HashSet<PathBuf> = HashSet::new();
    let mut merged_tuples: Vec<Value> = Vec::new();
    let mut total_m: u64 = 0;
    let mut total_files: u64 = 0;
    let mut total_us: u64 = 0;
    let mut any_trunc = false;
    let mut any_tier0 = false;
    let mut worst_cov: Option<String> = None;
    let mut scope_reason: Option<String> = None;
    let mut hidden_hint: u64 = 0;
    let mut hm_map: BTreeMap<String, (u64, u64)> = BTreeMap::new();

    let mut acct_scanned: Option<u64> = None;
    let mut acct_candidates: Option<u64> = None;
    let mut acct_trigram_pruned: u64 = 0;
    let mut acct_filtered_artifacts: u64 = 0;
    let mut acct_skipped_hidden: u64 = 0;
    let mut acct_scan_complete = true;
    let mut acct_trigram_used = false;
    let mut acct_hidden_probed_zero = true;

    let mut stats_searched: u64 = 0;
    let mut stats_candidates: u64 = 0;
    let mut stats_rejected: u64 = 0;
    let mut stats_skipped_folders: u64 = 0;
    let mut stats_elapsed_ms: u64 = 0;
    let mut has_stats = false;

    for (idx, (reply, used_tier0)) in raw_replies.into_iter().enumerate() {
        let subsumed = scope_is_subsumed(scopes, idx, opts);
        let fallback_base = scopes.get(idx).map_or_else(String::new, |s| {
            if s.is_file() {
                clean_path_str(s.parent().unwrap_or(s.as_path()))
            } else {
                clean_path_str(s)
            }
        });
        let reply_b = reply["b"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_base.as_str());

        any_tier0 |= used_tier0 || reply["tier0"].as_bool() == Some(true);
        total_us = total_us.saturating_add(reply["us"].as_u64().unwrap_or(0));
        any_trunc |=
            reply["trunc"].as_bool() == Some(true) || reply["truncated"].as_bool() == Some(true);
        if let Some(cov) = reply
            .get("cov")
            .and_then(Value::as_str)
            .or_else(|| reply.get("coverage").and_then(Value::as_str))
        {
            worst_cov = merge_coverage(worst_cov.as_deref(), Some(cov));
        }
        if scope_reason.is_none()
            && let Some(sr) = reply
                .get("sr")
                .and_then(Value::as_str)
                .or_else(|| reply.get("scope_reason").and_then(Value::as_str))
        {
            scope_reason = Some(sr.to_owned());
        }

        let mut scope_m = reply["m"].as_u64().unwrap_or(0);
        let scope_f_arr = reply["f"].as_array().cloned().unwrap_or_default();
        let mut scope_total_files = reply["total_matching_files"]
            .as_u64()
            .unwrap_or(scope_f_arr.len() as u64);

        let mut dup_m: u64 = 0;
        let mut dup_files: u64 = 0;
        for mut tuple in scope_f_arr {
            let Some((rel, cnt)) = tuple_rel_and_count(&tuple) else {
                continue;
            };
            let full = join_base_rel(reply_b, rel);
            if !seen_files.insert(full.clone()) {
                dup_m = dup_m.saturating_add(cnt);
                dup_files = dup_files.saturating_add(1);
                continue;
            }
            let new_rel = rel_from_base(&full, &common_base);
            rewrite_tuple_rel(&mut tuple, new_rel);
            merged_tuples.push(tuple);
        }

        scope_m = scope_m.saturating_sub(dup_m);
        scope_total_files = scope_total_files.saturating_sub(dup_files);
        total_m = total_m.saturating_add(scope_m);
        total_files = total_files.saturating_add(scope_total_files);

        let scope_ref = scopes.get(idx);
        let scope_always_hid =
            scope_ref.is_some_and(|s| opts.hidden || s.is_file() || path_contains_dot_component(s));
        if !subsumed {
            hidden_hint = hidden_hint
                .saturating_add(reply["hidden_matching_files_hint"].as_u64().unwrap_or(0));
            if let Some(a) = reply.get(crate::epistemic_cert::INTERNAL_ACCT_KEY) {
                if let Some(sc) = a["scanned"].as_u64() {
                    acct_scanned = Some(acct_scanned.unwrap_or(0).saturating_add(sc));
                }
                if let Some(ca) = a["candidates"].as_u64() {
                    acct_candidates = Some(acct_candidates.unwrap_or(0).saturating_add(ca));
                }
                acct_trigram_pruned =
                    acct_trigram_pruned.saturating_add(a["trigram_pruned"].as_u64().unwrap_or(0));
                acct_filtered_artifacts = acct_filtered_artifacts
                    .saturating_add(a["filtered_artifacts"].as_u64().unwrap_or(0));
                acct_skipped_hidden =
                    acct_skipped_hidden.saturating_add(a["skipped_hidden"].as_u64().unwrap_or(0));
                acct_scan_complete &= a["scan_complete"].as_bool().unwrap_or(true);
                acct_trigram_used |= a["trigram_used"].as_bool().unwrap_or(false);
                acct_hidden_probed_zero &=
                    a["hidden_probed_zero"].as_bool().unwrap_or(false) || scope_always_hid;
            } else {
                acct_hidden_probed_zero &= scope_always_hid;
            }
            if let Some(st) = reply.get("stats").and_then(Value::as_object) {
                has_stats = true;
                stats_searched = stats_searched.saturating_add(
                    st.get("files_searched")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                );
                stats_candidates = stats_candidates
                    .saturating_add(st.get("candidates").and_then(Value::as_u64).unwrap_or(0));
                stats_rejected = stats_rejected.saturating_add(
                    st.get("files_rejected")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                );
                stats_skipped_folders = stats_skipped_folders.saturating_add(
                    st.get("skipped_folders")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                );
                stats_elapsed_ms = stats_elapsed_ms
                    .saturating_add(st.get("elapsed_ms").and_then(Value::as_u64).unwrap_or(0));
            }
        } else if let Some(a) = reply.get(crate::epistemic_cert::INTERNAL_ACCT_KEY) {
            acct_scan_complete &= a["scan_complete"].as_bool().unwrap_or(true);
            acct_hidden_probed_zero &=
                a["hidden_probed_zero"].as_bool().unwrap_or(false) || scope_always_hid;
        }

        if let Some(hm) = reply.get("hm").and_then(Value::as_array) {
            for row in hm {
                if let Some(arr) = row.as_array()
                    && arr.len() == 3
                    && let (Some(dir), Some(mc), Some(fc)) =
                        (arr[0].as_str(), arr[1].as_u64(), arr[2].as_u64())
                {
                    let abs = join_base_rel(reply_b, dir);
                    let rebased = if abs == common_base {
                        ".".to_owned()
                    } else {
                        rel_from_base(&abs, &common_base)
                    };
                    if !subsumed {
                        let entry = hm_map.entry(rebased).or_insert((0, 0));
                        entry.0 = entry.0.saturating_add(mc);
                        entry.1 = entry.1.saturating_add(fc);
                    }
                }
            }
        }
    }

    total_files = total_files.max(merged_tuples.len() as u64);

    let mut out = Map::new();
    out.insert("b".into(), common_base_str.into());
    out.insert("m".into(), total_m.into());
    out.insert("total_matching_files".into(), total_files.into());
    out.insert("us".into(), total_us.into());
    out.insert("f".into(), Value::Array(merged_tuples));
    if any_trunc {
        out.insert("trunc".into(), true.into());
        if !hm_map.is_empty() {
            let mut hm_rows: Vec<(String, u64, u64)> = hm_map
                .into_iter()
                .map(|(d, (mc, fc))| (d, mc, fc))
                .collect();
            hm_rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            hm_rows.truncate(5);
            out.insert(
                "hm".into(),
                Value::Array(
                    hm_rows
                        .into_iter()
                        .map(|(d, mc, fc)| json!([d, mc, fc]))
                        .collect(),
                ),
            );
        }
    }
    if let Some(cov) = worst_cov
        && cov != "complete"
    {
        out.insert("cov".into(), cov.into());
    }
    if let Some(sr) = scope_reason {
        out.insert("sr".into(), sr.into());
    }
    if hidden_hint > 0 {
        out.insert("hidden_matching_files_hint".into(), hidden_hint.into());
    }
    if any_tier0 {
        out.insert("tier0".into(), true.into());
    }
    let mut acct = Map::new();
    if let Some(sc) = acct_scanned {
        acct.insert("scanned".into(), sc.into());
    }
    if let Some(ca) = acct_candidates {
        acct.insert("candidates".into(), ca.into());
    }
    acct.insert("trigram_pruned".into(), acct_trigram_pruned.into());
    acct.insert("filtered_artifacts".into(), acct_filtered_artifacts.into());
    acct.insert("skipped_hidden".into(), acct_skipped_hidden.into());
    acct.insert("scan_complete".into(), acct_scan_complete.into());
    acct.insert("trigram_used".into(), acct_trigram_used.into());
    acct.insert("hidden_probed_zero".into(), acct_hidden_probed_zero.into());
    out.insert(
        crate::epistemic_cert::INTERNAL_ACCT_KEY.into(),
        Value::Object(acct),
    );
    if has_stats {
        let mut st = json!({
            "files_searched": stats_searched,
            "files_matched": total_files,
            "total_matches": total_m,
            "candidates": stats_candidates,
            "files_rejected": stats_rejected,
            "skipped_folders": stats_skipped_folders,
            "elapsed_ms": stats_elapsed_ms,
        });
        if acct_trigram_pruned > 0 {
            st["scope_files_indexed"] =
                (stats_candidates.max(stats_searched) + acct_trigram_pruned).into();
            st["trigram_pruned"] = acct_trigram_pruned.into();
        }
        out.insert("stats".into(), st);
    }

    (Value::Object(out), common_base, any_tier0)
}

/// Applies unified `offset`, `max_files`, and `token_budget` caps after multi-scope merging and
/// fair branch scheduling so multi-scope output stays bounded like single-scope output.
fn apply_unified_limits(reply: &mut Value, opts: &GrepOpts) {
    let max_files = opts.limit.unwrap_or(grep::AGENT_MAX_FILES) as usize;
    let offset = opts.offset.unwrap_or(0) as usize;
    let budget = (opts.token_budget.unwrap_or(grep::AGENT_TOKEN_BUDGET) * 4) as usize;
    let base_len = reply["b"].as_str().map_or(0, str::len);
    let Some(arr) = reply.get_mut("f").and_then(Value::as_array_mut) else {
        return;
    };
    let original_len = arr.len();
    if offset > 0 {
        if offset >= arr.len() {
            arr.clear();
        } else {
            arr.drain(..offset);
        }
    }
    let mut trimmed = false;
    if arr.len() > max_files {
        arr.truncate(max_files);
        trimmed = true;
    }
    let mut used = base_len + 96;
    let mut keep = 0usize;
    for tuple in arr.iter() {
        let len = serde_json::to_string(tuple).map_or(0, |s| s.len()) + 1;
        if keep == 0 || used + len <= budget {
            used += len;
            keep += 1;
        } else {
            trimmed = true;
            break;
        }
    }
    if keep < arr.len() {
        arr.truncate(keep);
        trimmed = true;
    }
    let kept_len = arr.len();
    if trimmed || (offset > 0 && offset + kept_len < original_len) {
        reply["trunc"] = true.into();
    }
}

fn execute_merged_subquery(
    client: &mut Option<HelperClient>,
    sub_opts: &GrepOpts,
    scopes: &[PathBuf],
    prog: &str,
) -> Result<Value, String> {
    let mut raw_replies = Vec::with_capacity(scopes.len());
    for scope in scopes {
        let mut sub = sub_opts.clone();
        sub.offset = None;
        raw_replies.push(grep::execute_scope_query(
            client, &mut sub, scope, prog, false,
        )?);
    }
    let (merged, _, _) = merge_agent_grep_replies(scopes, raw_replies, sub_opts);
    Ok(merged)
}

/// Runs a unified multi-scope agent TOON grep (`scopes.len() > 1`, non-count, non-json):
/// executes all scopes over the shared `HelperClient`, merges into ONE deduplicated reply rebased
/// at their shared parent directory, runs unified zero-hit rescue / branch quota / symbol fusion /
/// X-Ray context / epistemic cert once, and emits one clean TOON block.
pub(crate) fn run_unified_multi_scope_grep(
    prog: &str,
    mut opts: GrepOpts,
    scopes: &[PathBuf],
    out: &mut impl Write,
    is_tty: bool,
    client: &mut Option<HelperClient>,
) -> Result<i32, String> {
    let user_offset = opts.offset;
    let mut query_opts = opts.clone();
    if let Some(off) = user_offset.filter(|&n| n > 0) {
        let lim = opts.limit.unwrap_or(grep::AGENT_MAX_FILES);
        query_opts.offset = None;
        query_opts.limit = Some(off.saturating_add(lim));
    }

    let mut raw_replies = Vec::with_capacity(scopes.len());
    for scope in scopes {
        raw_replies.push(grep::execute_scope_query(
            client,
            &mut query_opts,
            scope,
            prog,
            false,
        )?);
    }
    opts.auto_regex_literals = query_opts.auto_regex_literals;
    let per_scope_tier0: Vec<bool> = raw_replies.iter().map(|(_, t)| *t).collect();
    let (mut reply, common_base, used_tier0) = merge_agent_grep_replies(scopes, raw_replies, &opts);

    let mut hidden_probed_zero = scopes
        .iter()
        .all(|s| opts.hidden || s.is_file() || path_contains_dot_component(s));

    if reply["m"].as_u64().unwrap_or(0) == 0 && !grep::reply_has_matches(&reply, true) {
        struct RescueMeta {
            rescued: Option<Value>,
            hint: Option<Value>,
            case_note: Option<Value>,
            fuzzy_note: Option<Value>,
            near: Option<Value>,
        }
        let mut rescued_scopes: Vec<PathBuf> = Vec::new();
        let mut rescued_replies: Vec<(Value, bool)> = Vec::new();
        let mut all_scopes_probed_zero = true;
        let mut rescue_meta: Option<RescueMeta> = None;
        let mut merged_hidden_files: Vec<Value> = Vec::new();
        let mut merged_hidden_matches: u64 = 0;
        let mut merged_ci_matches: u64 = 0;
        let mut all_hidden_complete = true;
        let mut saw_hidden_rescue = false;
        for (idx, scope) in scopes.iter().enumerate() {
            let mut probe_reply = json!({
                "b": clean_path_str(if scope.is_file() { scope.parent().unwrap_or(scope) } else { scope }),
                "m": 0,
                "total_matching_files": 0,
                "us": 0,
                "f": [],
            });
            if crate::zero_hit_rescue::should_attempt(&opts, &probe_reply) {
                let probed = crate::zero_hit_rescue::rescue_scope(
                    &opts,
                    scope,
                    client.as_mut(),
                    per_scope_tier0[idx],
                    &mut probe_reply,
                );
                let scope_hid_ok =
                    probed || opts.hidden || scope.is_file() || path_contains_dot_component(scope);
                all_scopes_probed_zero &= scope_hid_ok;
                if let Some(hf) = probe_reply.get("hidden_files").and_then(Value::as_array)
                    && !hf.is_empty()
                {
                    saw_hidden_rescue = true;
                    let pb = probe_reply["b"].as_str().unwrap_or("");
                    for item in hf {
                        let mut cloned = item.clone();
                        if let Some((rel, _)) = tuple_rel_and_count(&cloned) {
                            let full = join_base_rel(pb, rel);
                            rewrite_tuple_rel(&mut cloned, rel_from_base(&full, &common_base));
                        }
                        merged_hidden_files.push(cloned);
                    }
                    merged_hidden_matches = merged_hidden_matches
                        .saturating_add(probe_reply["hidden_matches"].as_u64().unwrap_or(0));
                    all_hidden_complete &= probe_reply["hidden_complete"].as_bool() == Some(true);
                }
                if let Some(ci) = probe_reply["ci_matches"].as_u64().filter(|&n| n > 0) {
                    merged_ci_matches = merged_ci_matches.saturating_add(ci);
                }
                if probe_reply.get("rescued").is_some()
                    || grep::reply_has_matches(&probe_reply, true)
                {
                    if rescue_meta.is_none() {
                        rescue_meta = Some(RescueMeta {
                            rescued: probe_reply.get("rescued").cloned(),
                            hint: probe_reply.get("hint").cloned(),
                            case_note: probe_reply.get("case_note").cloned(),
                            fuzzy_note: probe_reply.get("fuzzy_note").cloned(),
                            near: probe_reply.get("near_matches").cloned(),
                        });
                    }
                    rescued_scopes.push(scope.clone());
                    rescued_replies.push((probe_reply, per_scope_tier0[idx]));
                }
            } else {
                all_scopes_probed_zero &=
                    opts.hidden || scope.is_file() || path_contains_dot_component(scope);
            }
        }
        hidden_probed_zero = all_scopes_probed_zero;
        if !rescued_replies.is_empty() {
            let (mut merged_rescued, _, _) =
                merge_agent_grep_replies(&rescued_scopes, rescued_replies, &opts);
            let rescued_base = merged_rescued["b"].as_str().unwrap_or("").to_owned();
            if rescued_base != clean_path_str(&common_base) {
                if let Some(arr) = merged_rescued.get_mut("f").and_then(Value::as_array_mut) {
                    for tuple in arr {
                        if let Some((rel, _)) = tuple_rel_and_count(tuple) {
                            let full = join_base_rel(&rescued_base, rel);
                            rewrite_tuple_rel(tuple, rel_from_base(&full, &common_base));
                        }
                    }
                }
                merged_rescued["b"] = clean_path_str(&common_base).into();
            }
            if let Some(meta) = rescue_meta {
                if let Some(v) = meta.rescued {
                    merged_rescued["rescued"] = v;
                }
                if let Some(v) = meta.hint {
                    merged_rescued["hint"] = v;
                }
                if let Some(v) = meta.case_note {
                    merged_rescued["case_note"] = v;
                }
                if let Some(v) = meta.fuzzy_note {
                    merged_rescued["fuzzy_note"] = v;
                }
                if let Some(v) = meta.near {
                    merged_rescued["near_matches"] = v;
                }
            }
            if merged_ci_matches > 0 {
                merged_rescued["ci_matches"] = merged_ci_matches.into();
            }
            reply = merged_rescued;
        } else {
            if saw_hidden_rescue {
                reply["hidden_files"] = Value::Array(merged_hidden_files);
                reply["hidden_matches"] = merged_hidden_matches.into();
                if all_hidden_complete {
                    reply["hidden_complete"] = true.into();
                }
            }
            if merged_ci_matches > 0 {
                reply["ci_matches"] = merged_ci_matches.into();
            }
        }
    }

    let eff_opts = grep::effective_rescued_opts(&opts, &reply);
    let line_cap = opts.max_columns.unwrap_or(grep::AGENT_LINE_CHARS) as usize;
    crate::branch_quota::apply(&eff_opts, &common_base, &mut reply, |sub_opts| {
        execute_merged_subquery(client, sub_opts, scopes, prog)
    })?;
    crate::context_enrich::promote_pascal_sites(&mut reply, &eff_opts, line_cap);
    crate::sym_fusion::bucket_and_fold(&eff_opts, &common_base, &mut reply, |sub_opts| {
        execute_merged_subquery(client, sub_opts, scopes, prog)
    })?;
    apply_unified_limits(&mut reply, &eff_opts);

    if grep::wants_micro_context(&opts) {
        crate::xray_context::add_xray_context(&mut reply, line_cap);
        crate::context_enrich::enrich_agent_reply(&mut reply, &eff_opts, line_cap);
    }
    crate::sym_fusion::fuse_callees(&eff_opts, &common_base, &mut reply, |sub_opts| {
        execute_merged_subquery(client, sub_opts, scopes, prog)
    })?;
    crate::sym_fusion::fuse_decl_refs(&eff_opts, &common_base, &mut reply, |sub_opts| {
        execute_merged_subquery(client, sub_opts, scopes, prog)
    })?;
    crate::skeleton_map::window_agent_long_lines(&mut reply, &eff_opts, line_cap);

    let any_match = grep::reply_has_matches(&reply, true);
    crate::compound::apply_grep_agent_transforms(&opts, &common_base, 1, &mut reply);
    crate::epistemic_cert::stamp(
        &mut reply,
        &opts,
        &common_base,
        crate::epistemic_cert::CertContext {
            hidden_probed_zero,
            used_tier0,
        },
    );
    if reply.get("hint").is_none() {
        grep::add_hidden_hint(&mut reply, &opts, &common_base);
    }
    grep::write_grep_output_for_terminal(out, &reply, &opts, is_tty).map_err(|e| e.to_string())?;
    if opts.auto_agent && !any_match {
        return Ok(1);
    }
    Ok(0)
}

/// Scans immediate subdirectories of `scope` (bounded to `CACHEDIR_SHALLOW_SCAN_CAP`) for
/// `CACHEDIR.TAG` marker files so helper `find` / `files` / `recent` queries exclude custom Cargo
/// target or cache folders (`target-bench/`, `cargo_out/`, etc.) inside the engine before `limit`.
pub(crate) fn cachedir_tag_not_globs(scope: &Path) -> Vec<String> {
    let Ok(rd) = fs::read_dir(scope) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten().take(CACHEDIR_SHALLOW_SCAN_CAP) {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if DEFAULT_AGENT_ARTIFACTS
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&name_str))
        {
            continue;
        }
        let dir_path = entry.path();
        if dir_path.join("CACHEDIR.TAG").is_file() {
            out.push(format!("{name_str}/"));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Merges `>= 2` raw helper (or Tier-0) `find`/`files`/`recent` replies into ONE deduplicated,
/// sorted, limit-capped reply rebased at their shared ancestor directory.
pub(crate) fn merge_find_or_recent_replies(
    scopes: &[PathBuf],
    replies: Vec<Value>,
    is_recent: bool,
    limit: usize,
    offset: usize,
) -> Value {
    let common_base = common_dir_for_scopes(scopes);
    let mut by_path: BTreeMap<String, Value> = BTreeMap::new();
    let mut deleted_by_path: BTreeMap<String, Value> = BTreeMap::new();
    let mut total_us: u64 = 0;
    let mut total_searched: u64 = 0;
    let mut has_searched = false;
    let mut any_trunc = false;
    let mut worst_cov: Option<String> = None;
    let mut cov_reason: Option<String> = None;
    let mut since_unix: Option<i64> = None;

    for (idx, reply) in replies.into_iter().enumerate() {
        total_us = total_us.saturating_add(reply["took_us"].as_u64().unwrap_or(0));
        let subsumed = scopes.get(idx).is_some_and(|target| {
            scopes[..idx]
                .iter()
                .any(|prev| prev != target && target.starts_with(prev))
        });
        if !subsumed && let Some(s) = reply["searched"].as_u64() {
            total_searched = total_searched.saturating_add(s);
            has_searched = true;
        }
        any_trunc |= reply["truncated"].as_bool() == Some(true);
        if let Some(cov) = reply["coverage"].as_str() {
            worst_cov = merge_coverage(worst_cov.as_deref(), Some(cov));
        }
        if cov_reason.is_none()
            && let Some(r) = reply["coverage_reason"].as_str()
            && !r.is_empty()
        {
            cov_reason = Some(r.to_owned());
        }
        if since_unix.is_none() {
            since_unix = reply["since_unix"].as_i64();
        }
        if let Some(hits) = reply["hits"].as_array() {
            for hit in hits {
                let key = crate::format::hit_display_path(hit);
                if key.is_empty() {
                    continue;
                }
                match by_path.get(&key) {
                    Some(prev)
                        if prev["mtime"].as_i64().unwrap_or(i64::MIN)
                            >= hit["mtime"].as_i64().unwrap_or(i64::MIN) => {}
                    _ => {
                        by_path.insert(key, hit.clone());
                    }
                }
            }
        }
        if let Some(deleted) = reply["deleted"].as_array() {
            for del in deleted {
                let key = crate::format::hit_display_path(del);
                if key.is_empty() {
                    continue;
                }
                deleted_by_path.entry(key).or_insert_with(|| del.clone());
            }
        }
    }

    let mut hits: Vec<(String, Value)> = by_path.into_iter().collect();
    if is_recent {
        hits.sort_by(|a, b| {
            let ma = a.1["mtime"].as_i64().unwrap_or(i64::MIN);
            let mb = b.1["mtime"].as_i64().unwrap_or(i64::MIN);
            mb.cmp(&ma).then_with(|| a.0.cmp(&b.0))
        });
    } else {
        hits.sort_by(|a, b| {
            let na = Path::new(&a.0)
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let nb = Path::new(&b.0)
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            na.cmp(&nb).then_with(|| a.0.cmp(&b.0))
        });
    }

    let total_unique = hits.len();
    let page_hits: Vec<Value> = hits
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(_, v)| v)
        .collect();
    let truncated = any_trunc || total_unique > offset.saturating_add(limit);

    let mut deleted: Vec<(String, Value)> = deleted_by_path.into_iter().collect();
    deleted.sort_by(|a, b| {
        let da = a.1["deleted_at"].as_i64().unwrap_or(i64::MIN);
        let db = b.1["deleted_at"].as_i64().unwrap_or(i64::MIN);
        db.cmp(&da).then_with(|| a.0.cmp(&b.0))
    });

    let mut out = json!({
        "ok": true,
        "took_us": total_us,
        "root": clean_path_str(&common_base),
        "coverage": worst_cov.unwrap_or_else(|| "complete".to_owned()),
        "total": total_unique,
        "total_is_lower_bound": any_trunc,
        "truncated": truncated,
        "hits": page_hits,
    });
    if has_searched {
        out["searched"] = total_searched.into();
    }
    if let Some(reason) = cov_reason {
        out["coverage_reason"] = reason.into();
    }
    if let Some(ts) = since_unix {
        out["since_unix"] = ts.into();
    }
    if is_recent {
        out["deleted"] = Value::Array(deleted.into_iter().map(|(_, v)| v).collect());
    }
    if truncated {
        out["next_offset"] = (offset.saturating_add(limit)).into();
    }
    out
}

/// Local Tier-0 directory walker for `hyp files` (and fallback for unindexed scopes /
/// `HYPERDRIVE_TIER0=1`), returning the exact JSON schema produced by `hyperdrive-helper`'s
/// `find` / `recent` ops while excluding `ARTIFACT_FOLDERS` and `CACHEDIR.TAG` directories.
pub(crate) fn tier0_find_reply(
    opts: &SearchOpts,
    scope: &Path,
    is_recent: bool,
) -> Result<Value, String> {
    let started = Instant::now();
    let deadline = started + TIER0_FIND_BUDGET;
    let show_hidden = opts.hidden || path_contains_dot_component(scope);

    let mut words: Vec<String> = Vec::new();
    let mut words_in_path = opts.words_in_path;
    for token in &opts.positionals {
        if token.contains('/') || (cfg!(windows) && token.contains('\\')) {
            words_in_path = true;
            for part in token.split(['/', '\\']).filter(|p| !p.trim().is_empty()) {
                words.push(part.to_ascii_lowercase());
            }
        } else {
            for part in token.split_whitespace() {
                words.push(part.to_ascii_lowercase());
            }
        }
    }

    let lower_exts: Vec<String> = opts.exts.iter().map(|e| e.to_ascii_lowercase()).collect();
    let lower_name_is: Vec<String> = opts
        .name_is
        .iter()
        .map(|n| n.to_ascii_lowercase())
        .collect();
    let lower_not_words: Vec<String> = opts
        .not_words
        .iter()
        .map(|w| w.to_ascii_lowercase())
        .collect();
    let mut exclude_path_words: Vec<String> = opts
        .exclude_path_words
        .iter()
        .map(|w| w.to_ascii_lowercase())
        .collect();
    if opts.agent && !opts.include_artifacts {
        for a in DEFAULT_AGENT_ARTIFACTS {
            let low = a.to_ascii_lowercase();
            if !exclude_path_words.contains(&low) {
                exclude_path_words.push(low);
            }
        }
    }
    let lower_prefix = opts.prefix.as_deref().map(str::to_ascii_lowercase);
    let lower_suffix = opts.suffix.as_deref().map(str::to_ascii_lowercase);
    let now_unix = crate::format::now_unix();
    let since_unix =
        is_recent.then(|| now_unix.saturating_sub(opts.since_secs.unwrap_or(300) as i64));
    let effective_mtime_min = match (opts.mtime_min, since_unix) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    struct WalkCtx<'a> {
        opts: &'a SearchOpts,
        scope: &'a Path,
        show_hidden: bool,
        words: &'a [String],
        words_in_path: bool,
        lower_exts: &'a [String],
        lower_name_is: &'a [String],
        lower_not_words: &'a [String],
        exclude_path_words: &'a [String],
        lower_prefix: Option<&'a str>,
        lower_suffix: Option<&'a str>,
        mtime_min: Option<i64>,
        deadline: Instant,
        visited: usize,
        stopped: bool,
        hits: Vec<(String, Value)>,
    }

    fn matches_glob_pat(pat: &str, name_low: &str, rel_low: &str) -> bool {
        if let Some(open) = pat.find('{')
            && let Some(close_rel) = pat[open..].find('}')
        {
            let close = open + close_rel;
            let (head, tail) = (&pat[..open], &pat[close + 1..]);
            return pat[open + 1..close]
                .split(',')
                .any(|alt| matches_glob_pat(&format!("{head}{alt}{tail}"), name_low, rel_low));
        }
        let p = pat.to_ascii_lowercase();
        if p.contains('/') {
            let p_clean = p.trim_start_matches("./");
            if let Some(dir_pat) = p_clean.strip_suffix('/') {
                let dir_pat = dir_pat.strip_prefix("**/").unwrap_or(dir_pat);
                rel_low
                    .rsplit_once('/')
                    .map(|(parent, _)| parent)
                    .is_some_and(|parent| {
                        if dir_pat.contains('/') {
                            glob_match(dir_pat, parent)
                        } else {
                            parent.split('/').any(|seg| glob_match(dir_pat, seg))
                        }
                    })
            } else {
                glob_match(p_clean.trim_start_matches("**/"), rel_low)
                    || glob_match(p_clean, rel_low)
            }
        } else {
            glob_match(&p, name_low)
        }
    }

    fn walk_dir(ctx: &mut WalkCtx<'_>, dir: &Path, depth: usize, in_hidden: bool) {
        if ctx.stopped || depth > TIER0_FIND_MAX_DEPTH {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<(std::ffi::OsString, fs::FileType)> = rd
            .filter_map(Result::ok)
            .filter_map(|e| e.file_type().ok().map(|t| (e.file_name(), t)))
            .collect();
        if depth > 0
            && !ctx.opts.include_artifacts
            && entries
                .iter()
                .any(|(n, t)| t.is_file() && n.eq_ignore_ascii_case("CACHEDIR.TAG"))
        {
            return;
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, ft) in entries {
            if ctx.stopped {
                return;
            }
            ctx.visited += 1;
            if (ctx.visited & 255) == 0
                && (Instant::now() >= ctx.deadline || ctx.visited >= TIER0_FIND_MAX_ENTRIES)
            {
                ctx.stopped = true;
                return;
            }
            let name_str = name.to_string_lossy();
            let name_low = name_str.to_ascii_lowercase();
            let is_hidden = in_hidden || name_str.starts_with('.');
            if is_hidden && !ctx.show_hidden {
                continue;
            }
            let path = dir.join(&name);
            let rel = rel_from_base(&path, ctx.scope);
            let rel_low = rel.to_ascii_lowercase();

            if ft.is_dir() {
                if !ctx.opts.include_artifacts
                    && ARTIFACT_FOLDERS
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(&name_str))
                {
                    continue;
                }
                if ctx
                    .exclude_path_words
                    .iter()
                    .any(|w| name_low.contains(w.as_str()))
                {
                    continue;
                }
                if ctx.opts.not_globs.iter().any(|g| {
                    if let Some(dg) = g.strip_suffix('/') {
                        let dg = dg.strip_prefix("**/").unwrap_or(dg).to_ascii_lowercase();
                        if dg.contains('/') {
                            glob_match(&dg, &rel_low)
                        } else {
                            glob_match(&dg, &name_low)
                        }
                    } else {
                        false
                    }
                }) {
                    continue;
                }
                maybe_record(ctx, &path, &name_low, &rel_low, "dir", is_hidden);
                walk_dir(ctx, &path, depth + 1, is_hidden);
            } else {
                let kind_str = if ft.is_symlink() { "link" } else { "file" };
                maybe_record(ctx, &path, &name_low, &rel_low, kind_str, is_hidden);
            }
        }
    }

    fn maybe_record(
        ctx: &mut WalkCtx<'_>,
        path: &Path,
        name_low: &str,
        rel_low: &str,
        kind_str: &str,
        is_hidden: bool,
    ) {
        if let Some(want_kind) = ctx.opts.kind
            && want_kind != kind_str
        {
            return;
        }
        if !ctx.lower_exts.is_empty() {
            if kind_str != "file" && ctx.opts.kind.is_none() {
                return;
            }
            let ext = name_low.rsplit_once('.').map(|(_, e)| e);
            if !ext.is_some_and(|e| ctx.lower_exts.iter().any(|want| want == e)) {
                return;
            }
        }
        if !ctx.words.is_empty() {
            let ok = if ctx.words_in_path {
                ctx.words.iter().all(|w| rel_low.contains(w.as_str()))
                    && ctx.words.iter().any(|w| name_low.contains(w.as_str()))
            } else {
                ctx.words.iter().all(|w| name_low.contains(w.as_str()))
            };
            if !ok {
                return;
            }
        }
        if !ctx.lower_name_is.is_empty() && !ctx.lower_name_is.iter().any(|n| n == name_low) {
            return;
        }
        if ctx
            .lower_not_words
            .iter()
            .any(|w| name_low.contains(w.as_str()))
        {
            return;
        }
        if ctx
            .exclude_path_words
            .iter()
            .any(|w| name_low.contains(w.as_str()))
        {
            return;
        }
        if let Some(pre) = ctx.lower_prefix
            && !name_low.starts_with(pre)
        {
            return;
        }
        if let Some(suf) = ctx.lower_suffix
            && !name_low.ends_with(suf)
        {
            return;
        }
        if !ctx.opts.globs.is_empty()
            && !ctx
                .opts
                .globs
                .iter()
                .any(|g| matches_glob_pat(g, name_low, rel_low))
        {
            return;
        }
        if ctx
            .opts
            .not_globs
            .iter()
            .any(|g| matches_glob_pat(g, name_low, rel_low))
        {
            return;
        }

        let meta = fs::symlink_metadata(path).ok();
        let size = meta.as_ref().map_or(0, fs::Metadata::len);
        let mtime = meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64);

        if let Some(min_sz) = ctx.opts.size_min
            && size < min_sz
        {
            return;
        }
        if let Some(max_sz) = ctx.opts.size_max
            && size > max_sz
        {
            return;
        }
        if let Some(min_mt) = ctx.mtime_min
            && mtime.is_none_or(|t| t < min_mt)
        {
            return;
        }
        if let Some(max_mt) = ctx.opts.mtime_max
            && mtime.is_none_or(|t| t > max_mt)
        {
            return;
        }

        let clean = clean_path_str(path);
        let mut entry = json!({
            "path": clean,
            "kind": kind_str,
            "size": size,
        });
        if let Some(ts) = mtime {
            entry["mtime"] = ts.into();
        }
        if is_hidden {
            entry["hidden"] = true.into();
        }
        ctx.hits.push((clean, entry));
    }

    let mut ctx = WalkCtx {
        opts,
        scope,
        show_hidden,
        words: &words,
        words_in_path,
        lower_exts: &lower_exts,
        lower_name_is: &lower_name_is,
        lower_not_words: &lower_not_words,
        exclude_path_words: &exclude_path_words,
        lower_prefix: lower_prefix.as_deref(),
        lower_suffix: lower_suffix.as_deref(),
        mtime_min: effective_mtime_min,
        deadline,
        visited: 0,
        stopped: false,
        hits: Vec::new(),
    };
    walk_dir(&mut ctx, scope, 0, false);

    if is_recent {
        ctx.hits.sort_by(|a, b| {
            let ma = a.1["mtime"].as_i64().unwrap_or(i64::MIN);
            let mb = b.1["mtime"].as_i64().unwrap_or(i64::MIN);
            mb.cmp(&ma).then_with(|| a.0.cmp(&b.0))
        });
    } else {
        ctx.hits.sort_by(|a, b| {
            let na = Path::new(&a.0)
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let nb = Path::new(&b.0)
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            na.cmp(&nb).then_with(|| a.0.cmp(&b.0))
        });
    }

    let limit = opts.limit.unwrap_or(crate::DEFAULT_LIMIT) as usize;
    let offset = opts.offset.unwrap_or(0) as usize;
    let total = ctx.hits.len();
    let truncated = ctx.stopped || total > offset.saturating_add(limit);
    let page_hits: Vec<Value> = ctx
        .hits
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(_, v)| v)
        .collect();

    let mut out = json!({
        "ok": true,
        "took_us": started.elapsed().as_micros() as u64,
        "root": clean_path_str(scope),
        "coverage": if ctx.stopped { "partial" } else { "complete" },
        "total": total,
        "total_is_lower_bound": ctx.stopped,
        "truncated": truncated,
        "searched": ctx.visited as u64,
        "hits": page_hits,
    });
    if let Some(ts) = since_unix {
        out["since_unix"] = ts.into();
    }
    if is_recent {
        out["deleted"] = json!([]);
    }
    if truncated {
        out["next_offset"] = (offset.saturating_add(limit)).into();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_dir_for_files_and_dirs() {
        let dir = std::env::temp_dir().join(format!("hd-ms-common-{}", std::process::id()));
        let sub_a = dir.join("crates");
        let sub_b = dir.join("apps");
        let _ = fs::create_dir_all(&sub_a);
        let _ = fs::create_dir_all(&sub_b);
        let f1 = sub_a.join("ondisk.rs");
        let f2 = sub_a.join("lib.rs");
        let _ = fs::write(&f1, "struct A;");
        let _ = fs::write(&f2, "struct B;");

        assert_eq!(common_dir_for_scopes(&[sub_a.clone(), sub_b.clone()]), dir);
        assert_eq!(common_dir_for_scopes(&[f1, f2]), sub_a);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_agent_grep_dedups_overlapping_scopes_and_merges_acct() {
        let root = PathBuf::from("/repo");
        let s1 = root.join("crates");
        let s2 = root.join("apps");
        let r1 = json!({
            "b": "/repo/crates",
            "m": 2,
            "total_matching_files": 1,
            "us": 100,
            "f": [["hd/src/lib.rs", 2, ["10:pub fn a()"]]],
            "_acct": {
                "scanned": 10,
                "candidates": 10,
                "trigram_pruned": 5,
                "filtered_artifacts": 1,
                "skipped_hidden": 0,
                "scan_complete": true,
                "trigram_used": true,
                "hidden_probed_zero": true
            }
        });
        let r2 = json!({
            "b": "/repo/apps",
            "m": 1,
            "total_matching_files": 1,
            "us": 50,
            "f": [["cli/main.rs", 1, ["4:pub fn b()"]]],
            "_acct": {
                "scanned": 5,
                "candidates": 5,
                "trigram_pruned": 2,
                "filtered_artifacts": 0,
                "skipped_hidden": 1,
                "scan_complete": true,
                "trigram_used": true,
                "hidden_probed_zero": true
            }
        });
        let (merged, base, any_t0) = merge_agent_grep_replies(
            &[s1, s2],
            vec![(r1, false), (r2, false)],
            &GrepOpts::default(),
        );
        assert_eq!(base, root);
        assert!(!any_t0);
        assert_eq!(merged["b"], "/repo");
        assert_eq!(merged["m"], 3);
        assert_eq!(merged["total_matching_files"], 2);
        assert_eq!(merged["us"], 150);
        assert_eq!(merged["f"][0][0], "crates/hd/src/lib.rs");
        assert_eq!(merged["f"][1][0], "apps/cli/main.rs");
        let acct = &merged[crate::epistemic_cert::INTERNAL_ACCT_KEY];
        assert_eq!(acct["scanned"], 15);
        assert_eq!(acct["trigram_pruned"], 7);
        assert_eq!(acct["filtered_artifacts"], 1);
        assert_eq!(acct["hidden_probed_zero"], true);
    }

    #[test]
    fn merge_find_dedups_and_sorts_recent_newest_first() {
        let s1 = PathBuf::from("/repo/crates");
        let s2 = PathBuf::from("/repo/apps");
        let r1 = json!({
            "ok": true,
            "took_us": 40,
            "coverage": "complete",
            "truncated": false,
            "hits": [
                {"path": "/repo/crates/a.rs", "kind": "file", "size": 10, "mtime": 100},
                {"path": "/repo/crates/b.rs", "kind": "file", "size": 20, "mtime": 300}
            ]
        });
        let r2 = json!({
            "ok": true,
            "took_us": 60,
            "coverage": "complete",
            "truncated": false,
            "hits": [
                {"path": "/repo/crates/b.rs", "kind": "file", "size": 20, "mtime": 300},
                {"path": "/repo/apps/c.rs", "kind": "file", "size": 30, "mtime": 200}
            ]
        });
        let merged = merge_find_or_recent_replies(&[s1, s2], vec![r1, r2], true, 10, 0);
        let hits = merged["hits"].as_array().unwrap();
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0]["path"], "/repo/crates/b.rs");
        assert_eq!(hits[1]["path"], "/repo/apps/c.rs");
        assert_eq!(hits[2]["path"], "/repo/crates/a.rs");
        assert_eq!(merged["took_us"], 100);
    }
}
