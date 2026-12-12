//! Privacy-pure Token-ROI telemetry (`EXP-W20-4` + `EXP-W22-6`, `hyp savings`).
//! Persists ONLY aggregate integer counters at `$XDG_CACHE_HOME/hyperdrive/savings.json`
//! (zero paths/queries/contents) and emits 0 bytes on agent stdout (`HYP_NO_SAVINGS=1`).

use crate::CommandMode;
use serde_json::{Map, Value, json};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{env, fs, process};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const KEYS: [&str; 6] = [
    "queries",
    "grep_equiv_bytes",
    "hyp_emitted_bytes",
    "bpe_tokens_saved",
    "extra_turns_avoided",
    "wall_ms_saved",
];
/// Conservative remaining-turn context re-read amplification (`1 + tau = 5` reads per payload).
pub const REMAINING_TURN_TAU: u64 = 4;
/// Conservative fixed prompt + tool-definition prefix tokens per coding-agent turn.
pub const SESSION_TURN_PREFIX_TOKENS: u64 = 12_000;

pub type Ledger = [u64; 6];
pub type SavingsHint = (bool, u64, u64, u64, u64, u64);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SavingsOpts {
    pub json: bool,
    pub reset: bool,
    pub dollars: bool,
    pub quota: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProviderTier {
    pub id: &'static str,
    pub label: &'static str,
    pub input_usd_per_1m: f64,
    pub cache_read_usd_per_1m: f64,
}

pub const PROVIDER_TIERS: [ProviderTier; 4] = [
    ProviderTier {
        id: "claude_sonnet",
        label: "Claude Sonnet",
        input_usd_per_1m: 3.00,
        cache_read_usd_per_1m: 0.30,
    },
    ProviderTier {
        id: "claude_opus",
        label: "Claude Opus",
        input_usd_per_1m: 15.00,
        cache_read_usd_per_1m: 1.50,
    },
    ProviderTier {
        id: "gemini_pro",
        label: "Gemini Pro",
        input_usd_per_1m: 1.25,
        cache_read_usd_per_1m: 0.31,
    },
    ProviderTier {
        id: "grok",
        label: "Grok",
        input_usd_per_1m: 3.00,
        cache_read_usd_per_1m: 0.75,
    },
];

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProviderCost {
    pub tier: ProviderTier,
    pub direct_usd: f64,
    pub session_usd: f64,
    pub uncached_session_usd: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SavingsMetrics {
    pub queries: u64,
    pub grep_equiv_bytes: u64,
    pub hyp_emitted_bytes: u64,
    pub bpe_tokens_saved: u64,
    pub turns_averted_est: u64,
    pub wall_ms_saved: u64,
    pub payload_pct_saved: f64,
    pub direct_payload_tokens_saved: u64,
    pub hyp_session_tokens: u64,
    pub grep_equiv_session_tokens: u64,
    pub amplified_context_tokens_saved: u64,
    pub session_pct_saved: f64,
    pub quota_multiplier_x: f64,
}

pub struct CountingWriter<W: Write>(pub W, pub u64);

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.0.write(buf)?;
        self.1 = self.1.saturating_add(n as u64);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

pub fn parse_savings_args(args: &[String]) -> Result<Option<SavingsOpts>, String> {
    let mut opts = SavingsOpts::default();
    for a in args {
        match a.as_str() {
            "-h" | "--help" => return Ok(None),
            "-j" | "--json" | "-a" | "--agent" => opts.json = true,
            "--reset" => opts.reset = true,
            "--dollars" | "--usd" | "--cost" => opts.dollars = true,
            "--quota" | "--multiplier" => opts.quota = true,
            _ => return Err(format!("unknown savings flag: {a}")),
        }
    }
    Ok(Some(opts))
}

pub(crate) fn hint_for_mode(mode: &CommandMode) -> Option<SavingsHint> {
    let ag = |a: bool, b: bool, c: bool| a || b || c;
    Some(match mode {
        CommandMode::Grep(o) if matches!(o.output, crate::grep::Output::Count) => {
            let u = o.scopes.len().max(1) as u64;
            (o.agent, 3, 0, u * 480, u64::from(u > 1), 220 * u)
        }
        CommandMode::Grep(o) => (o.agent, 2, 1_100, 0, 1, 320),
        CommandMode::Slice(o) => {
            let u = o.raw_specs.len().max(1) as u64;
            (ag(o.agent, o.auto_agent, o.toon), 4, 0, u * 2_400, u, 450)
        }
        CommandMode::Pack(o) => (ag(o.agent, o.auto_agent, o.toon), 5, 0, 8_000, 2, 600),
        CommandMode::Blast(o) => (ag(o.agent, o.auto_agent, o.toon), 4, 0, 4_800, 2, 500),
        CommandMode::Patch(o) => (ag(o.agent, o.auto_agent, o.toon), 1, 1_800, 0, 1, 250),
        CommandMode::Trace(o) => (ag(o.agent, o.auto_agent, o.toon), 4, 0, 3_600, 1, 350),
        CommandMode::Impact(o) => (ag(o.agent, o.auto_agent, o.toon), 4, 0, 4_200, 2, 450),
        CommandMode::Run(o) => (ag(o.agent, o.auto_agent, o.toon), 4, 0, 4_800, 1, 350),
        CommandMode::Brief(o) => (ag(o.agent, o.auto_agent, o.toon), 5, 0, 9_600, 3, 650),
        CommandMode::Rename(o) => (ag(o.agent, o.auto_agent, o.toon), 3, 2_400, 0, 2, 400),
        CommandMode::Sizes { agent, toon, .. } => (*agent || *toon, 2, 400, 0, 0, 350),
        CommandMode::Find(o) | CommandMode::Recent(o) => {
            (ag(o.agent, o.auto_agent, o.toon), 2, 400, 0, 0, 200)
        }
        _ => return None,
    })
}

fn ledger_path() -> Option<PathBuf> {
    if env::var_os("HYP_NO_SAVINGS").is_some_and(|v| v == "1") {
        return None;
    }
    let opts = [
        ("XDG_CACHE_HOME", "hyperdrive"),
        ("LOCALAPPDATA", "hyperdrive"),
        ("HOME", ".cache/hyperdrive"),
    ];
    opts.into_iter().find_map(|(k, s)| {
        env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(|b| PathBuf::from(b).join(s).join("savings.json"))
    })
}

pub fn load_ledger() -> Ledger {
    let mut vals = [0u64; 6];
    let raw = ledger_path().and_then(|p| fs::read_to_string(p).ok());
    if let Some(j) = raw.and_then(|r| serde_json::from_str::<Value>(&r).ok()) {
        for (i, k) in KEYS.iter().enumerate() {
            vals[i] = j[*k].as_u64().unwrap_or(0);
        }
    }
    vals
}

fn to_map(l: &Ledger) -> Map<String, Value> {
    let mut m = Map::from_iter([("v".into(), 1.into())]);
    for (i, k) in KEYS.iter().enumerate() {
        m.insert((*k).into(), l[i].into());
    }
    m
}

fn save_ledger(path: &Path, l: &Ledger) {
    if let Some(dir) = path.parent().filter(|p| fs::create_dir_all(p).is_ok()) {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".s-{}-{seq}.tmp", process::id()));
        if let Ok(b) = serde_json::to_vec(&Value::Object(to_map(l)))
            && fs::write(&tmp, b).is_ok()
            && fs::rename(&tmp, path).is_err()
        {
            let _ = fs::remove_file(&tmp);
        }
    }
}

pub fn record_batch(hints: &[SavingsHint], emitted: u64) {
    let agent: Vec<_> = hints.iter().copied().filter(|h| h.0).collect();
    let Some(path) = ledger_path().filter(|_| !agent.is_empty()) else {
        return;
    };
    let share = (emitted / agent.len() as u64).max(1);
    let (mut eq, mut turns, mut ms) = (0u64, 0u64, 0u64);
    for &(_, mul, add_eq, min_eq, dt, dms) in &agent {
        eq = eq.saturating_add(share.saturating_mul(mul).saturating_add(add_eq).max(min_eq));
        if !(mul == 2 && add_eq == 1_100 && emitted == 0) {
            turns = turns.saturating_add(dt);
        }
        ms = ms.saturating_add(dms);
    }
    if agent.len() >= 2 {
        turns = turns.saturating_add(1);
        ms = ms.saturating_add(150);
    }
    let tok = (eq.saturating_sub(emitted) / 4).saturating_add(turns.saturating_mul(1_600));
    let mut cur = load_ledger();
    let d = [agent.len() as u64, eq, emitted, tok, turns, ms];
    (0..6).for_each(|i| cur[i] = cur[i].saturating_add(d[i]));
    save_ledger(&path, &cur);
}

fn pct(l: &Ledger) -> f64 {
    if l[1] == 0 {
        0.0
    } else {
        (l[1].saturating_sub(l[2]) as f64 / l[1] as f64 * 100.0).clamp(0.0, 99.9)
    }
}

pub fn compute_metrics(l: &Ledger) -> SavingsMetrics {
    let [
        queries,
        grep_equiv_bytes,
        hyp_emitted_bytes,
        bpe_tokens_saved,
        turns_averted_est,
        wall_ms_saved,
    ] = *l;
    let hyp_direct = hyp_emitted_bytes.div_ceil(4);
    let grep_direct = grep_equiv_bytes.div_ceil(4);
    let direct_payload_tokens_saved = grep_direct.saturating_sub(hyp_direct);
    let amp = 1 + REMAINING_TURN_TAU;
    let hyp_session_tokens = queries
        .saturating_mul(SESSION_TURN_PREFIX_TOKENS)
        .saturating_add(hyp_direct.saturating_mul(amp));
    let raw_grep_session = queries
        .saturating_add(turns_averted_est)
        .saturating_mul(SESSION_TURN_PREFIX_TOKENS)
        .saturating_add(grep_direct.saturating_mul(amp));
    let grep_equiv_session_tokens = raw_grep_session.max(hyp_session_tokens);
    let amplified_context_tokens_saved =
        grep_equiv_session_tokens.saturating_sub(hyp_session_tokens);
    let quota_multiplier_x = if hyp_session_tokens == 0 {
        1.0
    } else {
        grep_equiv_session_tokens as f64 / hyp_session_tokens as f64
    };
    let session_pct_saved = if grep_equiv_session_tokens == 0 {
        0.0
    } else {
        (amplified_context_tokens_saved as f64 / grep_equiv_session_tokens as f64 * 100.0)
            .clamp(0.0, 99.9)
    };
    SavingsMetrics {
        queries,
        grep_equiv_bytes,
        hyp_emitted_bytes,
        bpe_tokens_saved,
        turns_averted_est,
        wall_ms_saved,
        payload_pct_saved: pct(l),
        direct_payload_tokens_saved,
        hyp_session_tokens,
        grep_equiv_session_tokens,
        amplified_context_tokens_saved,
        session_pct_saved,
        quota_multiplier_x,
    }
}

pub fn provider_costs(m: &SavingsMetrics) -> [ProviderCost; 4] {
    let cached_rereads = m
        .amplified_context_tokens_saved
        .saturating_sub(m.direct_payload_tokens_saved) as f64;
    let direct = m.direct_payload_tokens_saved as f64;
    let amplified = m.amplified_context_tokens_saved as f64;
    PROVIDER_TIERS.map(|tier| {
        let direct_usd = direct * tier.input_usd_per_1m / 1_000_000.0;
        let session_usd = direct_usd + cached_rereads * tier.cache_read_usd_per_1m / 1_000_000.0;
        let uncached_session_usd = amplified * tier.input_usd_per_1m / 1_000_000.0;
        ProviderCost {
            tier,
            direct_usd,
            session_usd,
            uncached_session_usd,
        }
    })
}

fn fmt_count(n: u64) -> String {
    match n {
        1_000_000.. => format!("{:.2}M", n as f64 / 1e6),
        1_000.. => format!("{:.1}K", n as f64 / 1e3),
        _ => n.to_string(),
    }
}

fn fmt_bytes(b: u64) -> String {
    match b {
        1_048_576.. => format!("{:.1} MB", b as f64 / 1_048_576.0),
        1_024.. => format!("{:.1} KB", b as f64 / 1_024.0),
        _ => format!("{b} B"),
    }
}

fn fmt_usd(v: f64) -> String {
    if v > 0.0 && v < 0.01 {
        format!("${v:.4}")
    } else {
        format!("${v:.2}")
    }
}

fn round_n(v: f64, scale: f64) -> f64 {
    (v * scale).round() / scale
}

pub fn format_quota_headline(m: &SavingsMetrics) -> String {
    format!(
        "{:.1}x more coding tasks per 5-hour subscription window",
        m.quota_multiplier_x
    )
}

pub fn format_roi_line(l: &Ledger) -> String {
    let m = compute_metrics(l);
    let tok = fmt_count(m.bpe_tokens_saved);
    let dur = match m.wall_ms_saved {
        60_000.. => format!(
            "{}m {}s",
            m.wall_ms_saved / 60_000,
            (m.wall_ms_saved % 60_000) / 1_000
        ),
        1_000.. => format!("{:.1}s", m.wall_ms_saved as f64 / 1e3),
        _ => format!("{}ms", m.wall_ms_saved),
    };
    let quota_suffix = if m.queries > 0 {
        format!(" | {:.1}x quota", m.quota_multiplier_x)
    } else {
        String::new()
    };
    format!(
        "Token Dominance ROI: {} agent queries | ~{tok} tokens saved (-{:.1}%) | ~${:.2} API equiv | {dur} latency saved{quota_suffix}",
        m.queries,
        m.payload_pct_saved,
        m.bpe_tokens_saved as f64 * 5e-6
    )
}

pub fn format_quota_block(m: &SavingsMetrics) -> String {
    format!(
        "Subscription Quota Multiplier: {} (-{:.1}% session tokens)\n  Direct payload saved (1.0x unamplified): ~{} tokens ({} grep-equiv vs {} hyp emitted, -{:.1}%)\n  Est. multi-turn session saved (tau={REMAINING_TURN_TAU}, {}K prefix/turn): ~{} tokens ({} hyp vs {} grep-equiv, {} turns averted)",
        format_quota_headline(m),
        m.session_pct_saved,
        fmt_count(m.direct_payload_tokens_saved),
        fmt_bytes(m.grep_equiv_bytes),
        fmt_bytes(m.hyp_emitted_bytes),
        m.payload_pct_saved,
        SESSION_TURN_PREFIX_TOKENS / 1_000,
        fmt_count(m.amplified_context_tokens_saved),
        fmt_count(m.hyp_session_tokens),
        fmt_count(m.grep_equiv_session_tokens),
        m.turns_averted_est,
    )
}

pub fn format_dollars_block(m: &SavingsMetrics) -> String {
    let costs = provider_costs(m);
    let mut lines = Vec::with_capacity(1 + costs.len());
    lines.push(format!(
        "API Cost Savings (Direct 1.0x unamplified = ~{} tok | Est. multi-turn tau={REMAINING_TURN_TAU} cache-aware = ~{} tok):",
        fmt_count(m.direct_payload_tokens_saved),
        fmt_count(m.amplified_context_tokens_saved),
    ));
    for c in costs {
        lines.push(format!(
            "  {:<13} (${:.2}/1M in, ${:.2}/1M cache): {} direct | {} session | {} uncached",
            c.tier.label,
            c.tier.input_usd_per_1m,
            c.tier.cache_read_usd_per_1m,
            fmt_usd(c.direct_usd),
            fmt_usd(c.session_usd),
            fmt_usd(c.uncached_session_usd),
        ));
    }
    lines.join("\n")
}

pub fn run_savings(opts: SavingsOpts, out: &mut impl Write) -> Result<i32, String> {
    if opts.reset
        && let Some(p) = ledger_path()
    {
        let _ = fs::remove_file(p);
    }
    let l = load_ledger();
    let m = compute_metrics(&l);
    if opts.json {
        let mut obj = to_map(&l);
        let pct_r = round_n(m.payload_pct_saved, 10.0);
        let usd = round_n(l[3] as f64 * 5e-6, 100.0);
        let costs = provider_costs(&m);
        let mut by_provider = Map::new();
        for c in costs {
            by_provider.insert(
                c.tier.id.into(),
                json!({
                    "label": c.tier.label,
                    "input_usd_per_1m": c.tier.input_usd_per_1m,
                    "cache_read_usd_per_1m": c.tier.cache_read_usd_per_1m,
                    "direct_usd": round_n(c.direct_usd, 10_000.0),
                    "session_usd": round_n(c.session_usd, 10_000.0),
                    "uncached_session_usd": round_n(c.uncached_session_usd, 10_000.0),
                }),
            );
        }
        obj.insert("ok".into(), true.into());
        obj.insert("payload_pct_saved".into(), pct_r.into());
        obj.insert("api_usd_saved".into(), usd.into());
        obj.insert(
            "quota_multiplier_x".into(),
            round_n(m.quota_multiplier_x, 100.0).into(),
        );
        obj.insert("quota_headline".into(), format_quota_headline(&m).into());
        obj.insert(
            "direct_payload_tokens_saved".into(),
            m.direct_payload_tokens_saved.into(),
        );
        obj.insert("hyp_session_tokens".into(), m.hyp_session_tokens.into());
        obj.insert(
            "grep_equiv_session_tokens".into(),
            m.grep_equiv_session_tokens.into(),
        );
        obj.insert(
            "amplified_context_tokens_saved".into(),
            m.amplified_context_tokens_saved.into(),
        );
        obj.insert(
            "session_pct_saved".into(),
            round_n(m.session_pct_saved, 10.0).into(),
        );
        obj.insert("turns_averted_est".into(), m.turns_averted_est.into());
        obj.insert(
            "model".into(),
            json!({
                "tau": REMAINING_TURN_TAU,
                "turn_prefix_tokens": SESSION_TURN_PREFIX_TOKENS,
            }),
        );
        obj.insert(
            "est_api_usd_saved_sonnet".into(),
            round_n(costs[0].session_usd, 10_000.0).into(),
        );
        obj.insert(
            "est_api_usd_saved_opus".into(),
            round_n(costs[1].session_usd, 10_000.0).into(),
        );
        obj.insert(
            "est_api_usd_saved_gemini".into(),
            round_n(costs[2].session_usd, 10_000.0).into(),
        );
        obj.insert(
            "est_api_usd_saved_grok".into(),
            round_n(costs[3].session_usd, 10_000.0).into(),
        );
        obj.insert("api_usd_by_provider".into(), Value::Object(by_provider));
        if opts.reset {
            obj.insert("reset".into(), true.into());
        }
        writeln!(out, "{}", Value::Object(obj)).map_err(|e| e.to_string())?;
    } else {
        writeln!(out, "{}", format_roi_line(&l)).map_err(|e| e.to_string())?;
        if opts.quota {
            writeln!(out, "{}", format_quota_block(&m)).map_err(|e| e.to_string())?;
        }
        if opts.dollars {
            writeln!(out, "{}", format_dollars_block(&m)).map_err(|e| e.to_string())?;
        }
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(0)
}
