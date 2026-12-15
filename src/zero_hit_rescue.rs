//! Sub-millisecond zero-hit auto-rescue for agent mode (`hyp g` / `hd g`).
//!
//! When an agent content search returns `0` matches (outside `-v`, `-L`, `-q`, or paged
//! `--offset`), this module probes up to three fast fallbacks inside the same CLI invocation:
//! 1. Stage A: ASCII case-folded (`-i`) probe when the primary query was case-sensitive (`1..=20` matches).
//! 2. Stage B: `camelCase`/`PascalCase` <-> `snake_case` identifier conversion (`-i`) for single identifiers.
//! 3. Stage C: lightweight hidden-dotfile (`-.`) probe (`max_files=5`) with strict secret redaction
//!    and line-number-only non-secret summaries (`"hidden_matches": K`, `"hidden_files": [...]`).

use crate::client;
use crate::format;
use crate::grep::{
    GrepOpts, Output, ScopeOutcome, agent_line_number, helper_scope, reply_has_matches,
};
use serde_json::{Value, json};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

const STAGE_A_MAX_MATCHES: u64 = 20;
const STAGE_C_MAX_FILES: u64 = 5;
const STAGE_C_PER_FILE: u64 = 3;
const STAGE_C_MAX_LINE_BYTES: usize = 200;

/// True when zero-hit rescue is allowed to run for this agent scope reply.
pub fn should_attempt(opts: &GrepOpts, reply: &Value) -> bool {
    opts.agent
        && !opts.invert
        && !opts.files_without_match
        && !opts.quiet
        && opts.offset.unwrap_or(0) == 0
        && !reply_has_matches(reply, true)
}

fn has_unescaped_ascii_letter(pattern: &str, is_regex: bool, uppercase_only: bool) -> bool {
    let mut escaped = false;
    for b in pattern.bytes() {
        if is_regex && escaped {
            escaped = false;
            continue;
        }
        if is_regex && b == b'\\' {
            escaped = true;
            continue;
        }
        if uppercase_only {
            if b.is_ascii_uppercase() {
                return true;
            }
        } else if b.is_ascii_alphabetic() {
            return true;
        }
    }
    false
}

/// True when the primary search was case-sensitive on at least one ASCII letter.
pub fn needs_case_rescue(opts: &GrepOpts) -> bool {
    if opts.case == "insensitive" {
        return false;
    }
    let is_regex = opts.mode == "regex";
    let uppercase_only = opts.case != "sensitive";
    if let Some(p) = opts.pattern.as_deref() {
        return has_unescaped_ascii_letter(p, is_regex, uppercase_only);
    }
    opts.patterns
        .iter()
        .any(|p| has_unescaped_ascii_letter(p, is_regex, uppercase_only))
}

/// Matches `^[A-Za-z][A-Za-z0-9_]{3,64}$`.
pub fn is_single_identifier(pattern: &str) -> bool {
    let b = pattern.as_bytes();
    (4..=65).contains(&b.len())
        && b[0].is_ascii_alphabetic()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}

/// Converts a single `camelCase`/`PascalCase` identifier to `snake_case` or a `snake_case`
/// identifier to `camelCase` (which matches both `camelCase` and `PascalCase` under `-i`).
pub fn convert_identifier_case(ident: &str) -> Option<(&'static str, String)> {
    if !is_single_identifier(ident) {
        return None;
    }
    if ident.contains('_') {
        let parts: Vec<&str> = ident.split('_').filter(|s| !s.is_empty()).collect();
        if parts.len() < 2 {
            return None;
        }
        let mut out = String::with_capacity(ident.len());
        for (idx, part) in parts.iter().enumerate() {
            let lower = part.to_ascii_lowercase();
            if idx == 0 {
                out.push_str(&lower);
            } else {
                let mut chars = lower.chars();
                if let Some(first) = chars.next() {
                    out.push(first.to_ascii_uppercase());
                    out.push_str(chars.as_str());
                }
            }
        }
        if out.eq_ignore_ascii_case(ident) {
            return None;
        }
        return Some(("snake_to_camel", out));
    }

    let bytes = ident.as_bytes();
    let mut out = String::with_capacity(bytes.len() + 6);
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_uppercase() {
            if i > 0 {
                let prev = bytes[i - 1];
                let next_is_lower = bytes.get(i + 1).is_some_and(u8::is_ascii_lowercase);
                if prev.is_ascii_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_ascii_uppercase() && next_is_lower)
                {
                    out.push('_');
                }
            }
            out.push(b.to_ascii_lowercase() as char);
        } else {
            out.push(b as char);
        }
    }
    if !out.contains('_') || out.eq_ignore_ascii_case(ident) {
        return None;
    }
    Some(("camel_to_snake", out))
}

fn run_probe(
    probe_opts: &GrepOpts,
    scope: &Path,
    client: Option<&mut client::HelperClient>,
    use_tier0: bool,
    hidden_only_tier0: bool,
) -> Option<Value> {
    if !use_tier0 && let Some(c) = client {
        match helper_scope(c, probe_opts, scope) {
            Ok(ScopeOutcome::Reply(reply)) => return Some(reply),
            Ok(ScopeOutcome::Tier0(_)) => {}
            Err(_) => return None,
        }
    }
    if hidden_only_tier0 {
        crate::tier0::search_hidden_only(probe_opts, scope).ok()
    } else {
        crate::tier0::search(probe_opts, scope).ok()
    }
}

fn is_secret_path(path: &Path, scope: &Path) -> bool {
    if path
        .file_name()
        .is_some_and(|n| crate::tier0::is_secret_file(&n.to_string_lossy()))
    {
        return true;
    }
    let rel = path.strip_prefix(scope).unwrap_or(path);
    for comp in rel.components() {
        if let Component::Normal(name) = comp {
            let s = name.to_string_lossy();
            let lower = s.to_ascii_lowercase();
            if matches!(lower.as_str(), ".ssh" | ".gnupg" | ".aws")
                || crate::tier0::is_secret_file(&s)
            {
                return true;
            }
        }
    }
    false
}

fn is_hidden_below(path: &Path, scope: &Path) -> bool {
    let rel = path.strip_prefix(scope).unwrap_or(path);
    rel.components()
        .any(|c| matches!(c, Component::Normal(n) if n.as_encoded_bytes().first() == Some(&b'.')))
}

fn rel_to_base(path: &Path, base: &Path) -> String {
    let raw = match path.strip_prefix(base) {
        Ok(r) if r.as_os_str().is_empty() => path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        Ok(r) => r
            .components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/"),
        Err(_) => path.to_string_lossy().into_owned(),
    };
    format::agent_clean(&raw)
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn extract_hidden_files(
    probe_reply: &Value,
    reply_base: &Path,
    scope: &Path,
) -> (Vec<Value>, bool) {
    let probe_base = probe_reply["b"].as_str().map(Path::new).unwrap_or(scope);
    let mut out = Vec::new();
    let mut any_lines_truncated = false;
    let Some(tuples) = probe_reply["f"].as_array() else {
        return (out, true);
    };
    for tuple in tuples {
        if out.len() >= STAGE_C_MAX_FILES as usize {
            any_lines_truncated = true;
            break;
        }
        let Some(parts) = tuple.as_array().filter(|p| p.len() == 3) else {
            continue;
        };
        let Some(rel) = parts[0].as_str() else {
            continue;
        };
        let count = parts[1].as_u64().unwrap_or(0);
        let abs = if Path::new(rel).is_absolute() {
            PathBuf::from(rel)
        } else {
            probe_base.join(rel)
        };
        if !is_hidden_below(&abs, scope) {
            continue;
        }
        let display_rel = rel_to_base(&abs, reply_base);
        let rows = parts[2].as_array().map(Vec::as_slice).unwrap_or(&[]);
        let has_redacted = rows
            .iter()
            .any(|v| v.as_str() == Some(crate::tier0::REDACTED));
        let sensitive_secret = crate::slice::classify_sensitive_file(&abs);
        if is_secret_path(&abs, scope) || sensitive_secret || has_redacted {
            out.push(json!([display_rel, count, [crate::tier0::REDACTED]]));
        } else {
            let mut safe_rows: Vec<String> = Vec::new();
            for row in rows.iter().filter_map(Value::as_str) {
                let Some((n, hit)) = agent_line_number(row) else {
                    continue;
                };
                if !hit {
                    continue;
                }
                if safe_rows.len() >= STAGE_C_PER_FILE as usize {
                    any_lines_truncated = true;
                    break;
                }
                let raw_text = row.split_once(':').map_or("", |(_, t)| t);
                let scrubbed = crate::slice::redact_secret_line(raw_text);
                let clean = format::agent_clean(&scrubbed);
                let capped = truncate_utf8_bytes(&clean, STAGE_C_MAX_LINE_BYTES);
                safe_rows.push(format!("{n}:{capped}"));
            }
            if count > safe_rows.len() as u64 {
                any_lines_truncated = true;
            }
            out.push(json!([display_rel, count, safe_rows]));
        }
    }
    (out, !any_lines_truncated)
}

/// Attempts Stages A -> B -> C on a 0-match agent `reply` for `scope`.
///
/// Stages A and B mutate `reply` with the rescued matches and `"rescued"` metadata so
/// `run_grep` returns exit code `0`. Stage C keeps `reply["m"] == 0` while enriching `reply`
/// with `"hidden_matches"`, `"hidden_files"`, and `"hidden_matching_files_hint"` so secret
/// values never leak and existing auto-agent exit expectations stay intact.
/// Returns `true` when Stage C ran a complete `-.` hidden probe and confirmed `0` hidden matches.
pub(crate) fn rescue_scope(
    opts: &GrepOpts,
    scope: &Path,
    mut client: Option<&mut client::HelperClient>,
    use_tier0: bool,
    reply: &mut Value,
) -> bool {
    let started = Instant::now();
    let base_us = reply["us"].as_u64().unwrap_or(0);
    let mut ci_matches_note: Option<u64> = None;
    let mut lit_re_checked = false;

    // Stage 0: Zero-hit regex rescue & `lit+re` confirmation (`EXP-W20-7`, Fable Section 3.4).
    if opts.patterns.is_empty()
        && let Some(pat) = opts.pattern.as_deref()
    {
        // 0a: Literal pattern with high-confidence regex syntax (`(pub )?fn`, `foo{2,4}`)
        // when `-F` was NOT passed -> auto-retry regex (`re=auto`).
        if opts.mode == "literal"
            && !opts.explicit_mode
            && crate::idiom_absorb::looks_like_rescuable_regex(pat)
        {
            let mut probe_opts = opts.clone();
            probe_opts.mode = "regex";
            probe_opts.auto_regex_literals.clear();
            if let Some(mut probe_reply) =
                run_probe(&probe_opts, scope, client.as_deref_mut(), use_tier0, false)
            {
                if reply_has_matches(&probe_reply, true) {
                    probe_reply["us"] = base_us
                        .saturating_add(started.elapsed().as_micros() as u64)
                        .into();
                    probe_reply["re"] = "auto".into();
                    probe_reply["rescued"] = "regex_pattern".into();
                    *reply = probe_reply;
                    return false;
                }
                lit_re_checked = true;
            }
        }
        // 0b: `-w 'A|B'` word-bounded alternation rescue (`\b(?:A|B)\b`).
        if opts.mode == "symbol"
            && let Some(word_re) = crate::idiom_absorb::word_alternation_regex(pat)
        {
            let mut probe_opts = opts.clone();
            probe_opts.mode = "regex";
            probe_opts.pattern = Some(word_re);
            probe_opts.auto_regex_literals.clear();
            if let Some(mut probe_reply) =
                run_probe(&probe_opts, scope, client.as_deref_mut(), use_tier0, false)
            {
                if reply_has_matches(&probe_reply, true) {
                    probe_reply["us"] = base_us
                        .saturating_add(started.elapsed().as_micros() as u64)
                        .into();
                    probe_reply["re"] = "auto".into();
                    probe_reply["rescued"] = "word_alternation".into();
                    *reply = probe_reply;
                    return false;
                }
                lit_re_checked = true;
            }
        }
        // 0c: Auto-promoted regex returning 0 hits -> retry original literal
        // (handles files that literally contain `\.`, `\{`, or `[{]`, and certifies `lit+re` on 0).
        if opts.mode == "regex"
            && !opts.explicit_mode
            && opts.auto_regex_literals.len() == 1
            && crate::idiom_absorb::has_safe_eager_regex(&opts.auto_regex_literals[0])
            && let Some(lit_opts) = crate::grep::literal_retry(opts)
            && let Some(mut probe_reply) =
                run_probe(&lit_opts, scope, client.as_deref_mut(), use_tier0, false)
        {
            if reply_has_matches(&probe_reply, true) {
                probe_reply["us"] = base_us
                    .saturating_add(started.elapsed().as_micros() as u64)
                    .into();
                probe_reply["rescued"] = "literal_fallback".into();
                *reply = probe_reply;
                return false;
            }
            lit_re_checked = true;
        }
    }

    let wants_stage_a = needs_case_rescue(opts);
    let stage_b_conv = if opts.patterns.is_empty() {
        opts.pattern.as_deref().and_then(convert_identifier_case)
    } else {
        None
    };

    // Fast combined negative check: when both Stage A (case-insensitive) and Stage B (camel/snake)
    // would run for a single literal pattern, check both in ONE multi-pattern pass first. On a true
    // 0-hit query this halves the full-tree scan count while preserving exact Stage A/B precedence
    // whenever either branch matches.
    let mut skip_a_and_b = false;
    if wants_stage_a
        && let Some((_, ref converted)) = stage_b_conv
        && opts.mode == "literal"
        && let Some(pat) = opts.pattern.as_deref()
    {
        let mut combined = opts.clone();
        combined.agent = false;
        combined.output = Output::Files;
        combined.case = "insensitive";
        combined.pattern = None;
        combined.patterns = vec![pat.to_owned(), converted.clone()];
        combined.auto_regex_literals.clear();
        // `>= 16` allows the helper's ephemeral scoped parallel scanner to fire on chunk 0
        // for 96..=2,048-file folders instead of stepping through serial 16/32/64 chunks.
        combined.limit = Some(16);
        combined.per_file = Some(1);
        if let Some(probe_reply) =
            run_probe(&combined, scope, client.as_deref_mut(), use_tier0, false)
            && probe_reply["ok"].as_bool() != Some(false)
            && !reply_has_matches(&probe_reply, false)
            && probe_reply["total_matches"].as_u64().unwrap_or(0) == 0
        {
            skip_a_and_b = true;
        }
    }

    // Stage A: Case-folded rescue (`1..=20` matches).
    if !skip_a_and_b && wants_stage_a {
        let mut probe_opts = opts.clone();
        probe_opts.case = "insensitive";
        if let Some(mut probe_reply) =
            run_probe(&probe_opts, scope, client.as_deref_mut(), use_tier0, false)
        {
            let m = probe_reply["m"].as_u64().unwrap_or(0);
            if (1..=STAGE_A_MAX_MATCHES).contains(&m) && reply_has_matches(&probe_reply, true) {
                probe_reply["us"] = base_us
                    .saturating_add(started.elapsed().as_micros() as u64)
                    .into();
                probe_reply["rescued"] = "case_insensitive".into();
                *reply = probe_reply;
                return false;
            }
            if m > STAGE_A_MAX_MATCHES {
                ci_matches_note = Some(m);
            }
        }
    }

    // Stage B: `camelCase` <-> `snake_case` identifier rescue with `-i`.
    if !skip_a_and_b && let Some((kind, converted)) = stage_b_conv {
        let mut probe_opts = opts.clone();
        probe_opts.case = "insensitive";
        probe_opts.pattern = Some(converted.clone());
        probe_opts.auto_regex_literals.clear();
        if let Some(mut probe_reply) =
            run_probe(&probe_opts, scope, client.as_deref_mut(), use_tier0, false)
        {
            let m = probe_reply["m"].as_u64().unwrap_or(0);
            if m >= 1 && reply_has_matches(&probe_reply, true) {
                probe_reply["us"] = base_us
                    .saturating_add(started.elapsed().as_micros() as u64)
                    .into();
                probe_reply["rescued"] = kind.into();
                probe_reply["rescued_pattern"] = converted.into();
                *reply = probe_reply;
                return false;
            }
        }
    }

    let mut hidden_probed_zero = false;
    // Stage C: Lightweight `-.` hidden-config count & redacted path/line-number probe.
    // On small folders (`<= 4,096` candidates) or Tier 0, scan dotfiles directly via
    // `tier0::search_hidden_only` so warm daemons neither re-scan all visible files nor spin up a
    // hidden complement index on a zero-hit query.
    let scope_candidates = reply[crate::epistemic_cert::INTERNAL_ACCT_KEY]["candidates"]
        .as_u64()
        .or_else(|| reply["candidates"].as_u64())
        .or_else(|| reply[crate::epistemic_cert::INTERNAL_ACCT_KEY]["scanned"].as_u64())
        .unwrap_or(0);
    let stage_c_local_only = use_tier0 || (scope.is_dir() && scope_candidates <= 4_096);
    if !opts.hidden && !crate::path_contains_dot_component(scope) && !scope.is_file() {
        let mut probe_opts = opts.clone();
        probe_opts.hidden = true;
        probe_opts.output = Output::Matches;
        probe_opts.context = Some(0);
        probe_opts.before_context = None;
        probe_opts.after_context = None;
        probe_opts.only_matching = false;
        probe_opts.limit = Some(STAGE_C_MAX_FILES);
        probe_opts.per_file = Some(STAGE_C_PER_FILE);
        if let Some(probe_reply) = run_probe(&probe_opts, scope, client, stage_c_local_only, true) {
            let reply_base = reply["b"].as_str().map(Path::new).unwrap_or(scope);
            let (hidden_files, all_lines_shown) =
                extract_hidden_files(&probe_reply, reply_base, scope);
            if !hidden_files.is_empty() {
                let k = probe_reply["total_matching_files"]
                    .as_u64()
                    .unwrap_or(hidden_files.len() as u64)
                    .max(hidden_files.len() as u64);
                let probe_trunc = probe_reply["trunc"].as_bool() == Some(true)
                    || probe_reply.get("cov").is_some()
                    || probe_reply.get("sr").is_some();
                let complete = all_lines_shown && !probe_trunc && k <= hidden_files.len() as u64;
                reply["hidden_matches"] = k.into();
                reply["hidden_files"] = Value::Array(hidden_files);
                reply["hidden_matching_files_hint"] = k.into();
                if complete {
                    reply["hidden_complete"] = true.into();
                }
                reply["us"] = base_us
                    .saturating_add(started.elapsed().as_micros() as u64)
                    .into();
                return false;
            }
            let probe_complete = probe_reply["trunc"].as_bool() != Some(true)
                && probe_reply.get("cov").is_none()
                && probe_reply.get("sr").is_none()
                && probe_reply["_acct"]["scan_complete"].as_bool() != Some(false);
            if probe_complete {
                hidden_probed_zero = true;
            }
        }
    }

    if let Some(ci_n) = ci_matches_note {
        reply["ci_matches"] = ci_n.into();
        reply["us"] = base_us
            .saturating_add(started.elapsed().as_micros() as u64)
            .into();
    }
    if lit_re_checked {
        reply["lit+re"] = true.into();
        reply["us"] = base_us
            .saturating_add(started.elapsed().as_micros() as u64)
            .into();
    }
    hidden_probed_zero
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grep::parse_grep_args;

    fn parse(list: &[&str]) -> GrepOpts {
        let argv: Vec<String> = list.iter().map(|s| (*s).to_owned()).collect();
        parse_grep_args(&argv).unwrap().expect("opts")
    }

    #[test]
    fn identifier_detection_and_conversions() {
        assert_eq!(
            convert_identifier_case("verifyQuantumMerkleProof"),
            Some(("camel_to_snake", "verify_quantum_merkle_proof".into()))
        );
        assert_eq!(
            convert_identifier_case("VerifyQuantumMerkleProof"),
            Some(("camel_to_snake", "verify_quantum_merkle_proof".into()))
        );
        assert_eq!(
            convert_identifier_case("verify_quantum_merkle_proof"),
            Some(("snake_to_camel", "verifyQuantumMerkleProof".into()))
        );
        assert_eq!(
            convert_identifier_case("VERIFY_QUANTUM_MERKLE_PROOF"),
            Some(("snake_to_camel", "verifyQuantumMerkleProof".into()))
        );
        assert_eq!(
            convert_identifier_case("HTTPServer"),
            Some(("camel_to_snake", "http_server".into()))
        );
        assert_eq!(
            convert_identifier_case("getURL"),
            Some(("camel_to_snake", "get_url".into()))
        );
        for skip in ["abc", "lowercase", "ALLCAPS", "foo::bar", "a|b", "foo_"] {
            assert_eq!(convert_identifier_case(skip), None, "{skip}");
        }
        assert!(is_single_identifier(&"a".repeat(65)));
        assert!(!is_single_identifier(&"a".repeat(66)));
    }

    #[test]
    fn case_rescue_eligibility_respects_smart_case_and_escapes() {
        assert!(needs_case_rescue(&parse(&["-a", "VerifyProof"])));
        assert!(needs_case_rescue(&parse(&["-a", "-s", "verify"])));
        assert!(!needs_case_rescue(&parse(&["-a", "verify"])));
        assert!(!needs_case_rescue(&parse(&["-a", "-i", "VerifyProof"])));
        assert!(!needs_case_rescue(&parse(&["-a", "-s", "12345"])));
        assert!(!needs_case_rescue(&parse(&["-a", "-E", r"\S+"])));
        assert!(needs_case_rescue(&parse(&["-a", "-E", r"\bVerify\b"])));
    }

    #[test]
    fn should_attempt_guards_negative_and_non_agent_modes() {
        let zero = json!({"m": 0, "f": []});
        let hit = json!({"m": 1, "f": [["a.rs", 1, ["1:x"]]]});
        assert!(should_attempt(&parse(&["-a", "Foo"]), &zero));
        assert!(!should_attempt(&parse(&["-a", "Foo"]), &hit));
        assert!(!should_attempt(&parse(&["Foo"]), &zero));
        assert!(!should_attempt(&parse(&["-a", "-v", "Foo"]), &zero));
        assert!(!should_attempt(&parse(&["-a", "-L", "Foo"]), &zero));
        assert!(!should_attempt(&parse(&["-a", "-q", "Foo"]), &zero));
        assert!(!should_attempt(
            &parse(&["-a", "--offset", "5", "Foo"]),
            &zero
        ));
    }

    #[test]
    fn secret_paths_never_emit_line_numbers() {
        let scope = Path::new("/repo");
        let probe = json!({
            "b": "/repo",
            "m": 2,
            "total_matching_files": 2,
            "f": [
                [".config/app.toml", 1, ["1:token_mode = \"strict\""]],
                [".env.production", 1, ["<redacted-secret-file>"]],
                [".ssh/config", 1, ["2:IdentityFile ~/.ssh/id"]]
            ]
        });
        let (out, all_shown) = extract_hidden_files(&probe, scope, scope);
        assert!(all_shown);
        assert_eq!(
            out,
            vec![
                json!([".config/app.toml", 1, ["1:token_mode = \"strict\""]]),
                json!([".env.production", 1, ["<redacted-secret-file>"]]),
                json!([".ssh/config", 1, ["<redacted-secret-file>"]]),
            ]
        );
        let text = Value::Array(out).to_string();
        assert!(text.contains("strict"));
        assert!(!text.contains("IdentityFile"));
    }
}
