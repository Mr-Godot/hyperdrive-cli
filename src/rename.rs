//! `EXP-W22-4`: Comment/string-safe atomic multi-file symbol refactorer (`hyp rename`).
//!
//! Prefilters via `.hdtri` `Mode::Symbol` (with Tier 0 fallback), skips `.env*`/secrets, lockfiles,
//! artifacts, symlinks, and outside-root paths, masks comments/strings via `blast::mask_non_code`,
//! applies all-or-nothing atomic writes, and supports `--verify [<CMD>]` + `--rollback-on-fail`.

use crate::blast::{MASK_CODE, MASK_COMMENT, mask_non_code, word_match_spans};
use crate::client::HelperClient;
use crate::patch_check::{
    SharedEditFlags, atomic_write_batch, collect_safe_symbol_files, consume_verify_cmd,
    try_parse_shared_edit_flag,
};
use crate::patch_verify::{
    VerifyRunCfg, detect_verify_cmd, exec_verify_and_diag, verify_json, verify_toon_tag,
    write_verify_diag_toon,
};
use crate::toon_sigil::sanitize_line;
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct RenameOpts {
    pub old_sym: String,
    pub new_sym: String,
    pub scope: PathBuf,
    pub dry_run: bool,
    pub include_comments: bool,
    pub verify: Option<Option<String>>,
    pub rollback_on_fail: bool,
    pub no_wait: bool,
    pub json: bool,
    pub agent: bool,
    pub auto_agent: bool,
    pub toon: bool,
}

pub struct RewriteStats {
    pub new_text: String,
    pub sites_replaced: usize,
    pub comments_skipped: usize,
    pub strings_skipped: usize,
    pub collision_line: Option<usize>,
}

pub fn rename_help_text(prog: &str) -> String {
    format!(
        "{prog} rename <OLD> <NEW> [-d DIR] [-n] [--include-comments] [--verify [CMD]] [--rollback-on-fail] [-a|-j|--toon|--human]"
    )
}

pub(crate) fn clause_can_end_before_plus(body: &[String]) -> bool {
    let (mut i, mut pos) = (1, 0usize);
    while i < body.len() {
        let a = body[i].as_str();
        if a == "--" {
            return pos + body.len().saturating_sub(i + 1) >= 2;
        }
        if matches!(a, "-d" | "--dir" | "--scope" | "--root") {
            if i + 1 >= body.len() {
                return false;
            }
            i += 2;
        } else if matches!(a, "--verify" | "--test") {
            let _ = consume_verify_cmd(body, &mut i, pos < 2);
            i += 1;
        } else {
            pos += usize::from(!a.starts_with('-'));
            i += 1;
        }
    }
    pos >= 2
}

pub fn parse_rename_args_at(args: &[String], cwd: &Path) -> Result<Option<RenameOpts>, String> {
    let mut f = SharedEditFlags::default();
    let (mut inc_cmt, mut pos, mut dd, mut i) = (false, Vec::new(), false, 0usize);
    while i < args.len() {
        let a = &args[i];
        if dd || !a.starts_with('-') || a.len() == 1 {
            pos.push(a.clone());
        } else if a == "--" {
            dd = true;
        } else if a == "--include-comments" {
            inc_cmt = true;
        } else {
            match try_parse_shared_edit_flag(args, &mut i, pos.len(), &mut f, cwd)? {
                None => return Ok(None),
                Some(true) => {}
                Some(false) => return Err(format!("unknown rename flag: {a}")),
            }
        }
        i += 1;
    }
    let id = |s: &str| {
        let mut c = s.chars();
        c.next().is_some_and(|x| x == '_' || x.is_alphabetic())
            && c.all(|x| x == '_' || x.is_alphanumeric())
    };
    let [old_s, new_s] = pos.as_slice() else {
        if f.verify.is_some() {
            return Err("expected <OLD_SYM> <NEW_SYM> before --verify [<CMD>] (e.g. hyp rename old_fn new_fn --verify 'pytest')".into());
        }
        return Err("expected <OLD_SYM> <NEW_SYM> (see 'rename --help')".into());
    };
    if !id(old_s) || !id(new_s) || old_s == new_s {
        return Err("OLD_SYM and NEW_SYM must be distinct valid identifiers".into());
    }
    let scope = f
        .root
        .map_or_else(|| crate::canonical_dir_at(cwd, "."), Ok)?;
    Ok(Some(RenameOpts {
        old_sym: old_s.clone(),
        new_sym: new_s.clone(),
        scope,
        dry_run: f.dry_run,
        include_comments: inc_cmt,
        verify: f.verify,
        rollback_on_fail: f.rollback_on_fail,
        no_wait: f.no_wait,
        json: f.json,
        agent: f.agent,
        auto_agent: false,
        toon: f.toon,
    }))
}

pub fn rewrite_source(
    src: &str,
    ext: &str,
    old: &str,
    new: &str,
    include_comments: bool,
) -> RewriteStats {
    let kind = mask_non_code(src, ext, include_comments);
    let (mut hits, mut c_skip, mut s_skip) = (Vec::new(), 0usize, 0usize);
    for (s, e) in word_match_spans(src, old) {
        match kind[s] {
            MASK_CODE => hits.push((s, e)),
            MASK_COMMENT => c_skip += 1,
            _ => s_skip += 1,
        }
    }
    let col = if hits.is_empty() {
        None
    } else {
        word_match_spans(src, new)
            .into_iter()
            .find(|&(s, _)| kind[s] == MASK_CODE)
            .map(|(s, _)| src[..s].bytes().filter(|&b| b == b'\n').count() + 1)
    };
    let mut new_text = src.to_owned();
    for &(s, e) in hits.iter().rev() {
        new_text.replace_range(s..e, new);
    }
    RewriteStats {
        new_text,
        sites_replaced: hits.len(),
        comments_skipped: c_skip,
        strings_skipped: s_skip,
        collision_line: col,
    }
}

pub(crate) fn run_rename_with_client(
    o: RenameOpts,
    out: &mut impl Write,
    client: &mut Option<HelperClient>,
    tried: &mut bool,
) -> Result<i32, String> {
    if !o.dry_run
        && let Some(v) = &o.verify
    {
        let _ = detect_verify_cmd(&o.scope, v.as_deref())?;
    }
    let (cands, secrets) =
        collect_safe_symbol_files(&o.old_sym, &o.scope, o.no_wait, client, tried)?;
    let (mut edits, mut c_skip, mut s_skip, mut cols) = (Vec::new(), 0usize, 0usize, Vec::new());
    for (canon, rel) in cands {
        let Ok(src) = fs::read_to_string(&canon) else {
            continue;
        };
        let ext = canon.extension().and_then(|e| e.to_str()).unwrap_or("");
        let st = rewrite_source(&src, ext, &o.old_sym, &o.new_sym, o.include_comments);
        c_skip += st.comments_skipped;
        s_skip += st.strings_skipped;
        if let Some(ln) = st.collision_line
            && cols.len() < 5
        {
            cols.push(format!("{rel}:{ln}: '{}' already exists", o.new_sym));
        }
        if st.sites_replaced > 0 {
            edits.push((canon, rel, src.into_bytes(), st.new_text, st.sites_replaced));
        }
    }
    let sites: usize = edits.iter().map(|e| e.4).sum();
    if !o.dry_run && !edits.is_empty() {
        let it = edits
            .iter()
            .map(|e| (e.0.as_path(), e.2.as_slice(), e.3.as_bytes()));
        atomic_write_batch(it)?;
    }
    let pre: Vec<_> = edits.iter().map(|e| (e.0.clone(), e.2.clone())).collect();
    let vres = if !o.dry_run
        && let Some(v) = &o.verify
    {
        let cfg = VerifyRunCfg {
            scope: &o.scope,
            explicit: v.as_deref(),
            do_rollback: o.rollback_on_fail,
            pre_images: &pre,
            diag_budget: 740,
            no_wait: o.no_wait,
        };
        Some(exec_verify_and_diag(cfg, client, tried)?)
    } else {
        None
    };
    let passed = vres.as_ref().is_none_or(|v| v.passed);
    let status = if o.dry_run {
        "dry_run"
    } else if passed {
        "ok"
    } else {
        "fail"
    };
    (|| -> std::io::Result<()> {
        if o.agent && o.toon && !o.json {
            let vt = verify_toon_tag(vres.as_ref());
            writeln!(out, "# rename old={} new={} status={status} files_updated={} sites_replaced={sites} comments_skipped={c_skip} strings_skipped={s_skip} secrets_skipped={secrets}{vt}", sanitize_line(&o.old_sym).0, sanitize_line(&o.new_sym).0, edits.len())?;
            if !edits.is_empty() {
                let lbl = if o.dry_run { "would_update" } else { "updated" };
                let xs: Vec<_> = edits.iter().map(|e| format!("{}:{}", sanitize_line(&e.1).0, e.4)).collect();
                writeln!(out, "{lbl} ({}): {}", edits.len(), xs.join(", "))?;
            }
            for w in &cols { writeln!(out, "# warn {}", sanitize_line(w).0)?; }
            if let Some(v) = &vres { write_verify_diag_toon(v, out)?; }
            if vres.as_ref().and_then(|v| v.diag.as_ref()).is_none() { writeln!(out, "# end")?; }
        } else {
            let fj: Vec<Value> = edits.iter().map(|e| json!({"path": e.1, "sites": e.4})).collect();
            let mut p = json!({ "ok": passed, "old": o.old_sym, "new": o.new_sym, "status": status, "dry_run": o.dry_run, "files_updated": edits.len(), "sites_replaced": sites, "comments_skipped": c_skip, "strings_skipped": s_skip, "secrets_skipped": secrets, "files": fj, "collision_warnings": cols });
            if let Some(v) = &vres { p["verify"] = verify_json(v); if let Some(d) = &v.diag { p["diag"] = d.json.clone(); } }
            serde_json::to_writer(&mut *out, &p)?;
            out.write_all(b"\n")?;
        }
        out.flush()
    })().map_err(|e| e.to_string())?;
    let rc = if passed {
        0
    } else {
        vres.map_or(1, |v| v.rc.max(1))
    };
    Ok(rc)
}
