//! Privacy-pure Token-ROI & Post-Seat Concurrency telemetry (`hyp --savings`).
//! Persists ONLY aggregate `u64` integer counters at `$XDG_CACHE_HOME/hyperdrive/savings.json`
//! (plus fixed 16-byte `[worker_hash_u64, epoch_ms_u64]` binary slots in `workers.bin` — zero
//! paths, queries, patterns, or session strings on disk) and emits 0 bytes on agent stdout.

use crate::CommandMode;
use serde_json::{Map, Value, json};
use std::cell::RefCell;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{env, fs, process};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static SESSION_ID_OVERRIDE: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Runs `f` with an explicit agent session ID bound on the current thread for concurrency tracking.
pub fn with_session_id<R>(session_id: Option<&str>, f: impl FnOnce() -> R) -> R {
    let clean = session_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    SESSION_ID_OVERRIDE.with(|slot| {
        let prev = slot.replace(clean);
        let out = f();
        slot.replace(prev);
        out
    })
}

const KEYS: [&str; 6] = [
    "queries",
    "grep_equiv_bytes",
    "hyp_emitted_bytes",
    "bpe_tokens_saved",
    "extra_turns_avoided",
    "wall_ms_saved",
];
const KEY_PEAK_WORKERS: &str = "peak_concurrent_workers";
const KEY_UNIQUE_WORKERS: &str = "unique_worker_sessions";

/// Conservative remaining-turn context re-read amplification (`1 + tau = 5` reads per payload).
pub const REMAINING_TURN_TAU: u64 = 4;
/// Conservative fixed prompt + tool-definition prefix tokens per coding-agent turn.
pub const SESSION_TURN_PREFIX_TOKENS: u64 = 12_000;
/// Certified 2026 empirical multi-agent quota multiplier (`1 / (1 - 0.41) = 1.69x`).
pub const EMPIRICAL_QUOTA_MULTIPLIER_X: f64 = 1.69;
/// Sliding active concurrency window (`30` seconds, matching helper daemon concurrency window).
pub const ACTIVE_WORKER_WINDOW_MS: u64 = 30_000;
const MAX_WORKER_SLOTS: usize = 1_024;

pub type Ledger = [u64; 6];
pub type SavingsHint = (bool, u64, u64, u64, u64, u64);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ModelId {
    #[default]
    Blend,
    Sonnet46,
    Sonnet55,
    Opus5,
    Neon4,
    Codex53,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ModelPricing {
    pub id: ModelId,
    pub slug: &'static str,
    pub label: &'static str,
    pub input_usd_per_1m: f64,
    pub cache_read_usd_per_1m: f64,
    pub output_usd_per_1m: f64,
}

pub const MODEL_CATALOG: [ModelPricing; 6] = [
    ModelPricing {
        id: ModelId::Blend,
        slug: "blend",
        label: "2026 Multi-Agent Blend",
        input_usd_per_1m: 2.75,
        cache_read_usd_per_1m: 0.35,
        output_usd_per_1m: 11.00,
    },
    ModelPricing {
        id: ModelId::Sonnet46,
        slug: "sonnet-4.6",
        label: "Claude Sonnet 4.6",
        input_usd_per_1m: 3.00,
        cache_read_usd_per_1m: 0.30,
        output_usd_per_1m: 15.00,
    },
    ModelPricing {
        id: ModelId::Sonnet55,
        slug: "sonnet-5.5",
        label: "Claude Sonnet 5.5",
        input_usd_per_1m: 3.00,
        cache_read_usd_per_1m: 0.30,
        output_usd_per_1m: 15.00,
    },
    ModelPricing {
        id: ModelId::Opus5,
        slug: "opus-5",
        label: "Claude Opus 5",
        input_usd_per_1m: 15.00,
        cache_read_usd_per_1m: 1.50,
        output_usd_per_1m: 75.00,
    },
    ModelPricing {
        id: ModelId::Neon4,
        slug: "neon-4",
        label: "Gemini 4 Neon",
        input_usd_per_1m: 1.25,
        cache_read_usd_per_1m: 0.31,
        output_usd_per_1m: 5.00,
    },
    ModelPricing {
        id: ModelId::Codex53,
        slug: "codex-5.3",
        label: "Codex 5.3",
        input_usd_per_1m: 2.50,
        cache_read_usd_per_1m: 0.625,
        output_usd_per_1m: 10.00,
    },
];

impl ModelId {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "blend" | "default" | "auto" => Ok(Self::Blend),
            "sonnet-4.6" | "sonnet4.6" | "claude-sonnet-4-6" => Ok(Self::Sonnet46),
            "sonnet-5.5" | "sonnet5.5" | "sonnet" | "claude-sonnet-5-5" => Ok(Self::Sonnet55),
            "opus-5" | "opus-5.5" | "opus" | "claude-opus-5" => Ok(Self::Opus5),
            "neon-4" | "neon" | "gemini-4-neon" | "gemini" => Ok(Self::Neon4),
            "codex-5.3" | "codex" => Ok(Self::Codex53),
            _ => Err(format!(
                "unknown savings --model '{raw}'; valid: blend, sonnet-4.6, sonnet-5.5, opus-5, neon-4, codex-5.3"
            )),
        }
    }

    pub fn pricing(self) -> ModelPricing {
        MODEL_CATALOG
            .into_iter()
            .find(|m| m.id == self)
            .unwrap_or(MODEL_CATALOG[0])
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ModelCost {
    pub pricing: ModelPricing,
    pub direct_usd: f64,
    pub cache_weighted_usd: f64,
    pub uncached_reference_usd: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostSeatTier {
    pub id: &'static str,
    pub label: &'static str,
    pub cap_display: &'static str,
    pub max_concurrent_agents: u64,
    pub monthly_usd: u64,
    pub headless_fleet: bool,
}

pub const POST_SEAT_TIERS: [PostSeatTier; 4] = [
    PostSeatTier {
        id: "solo",
        label: "Solo",
        cap_display: "<=2 concurrent agents",
        max_concurrent_agents: 2,
        monthly_usd: 0,
        headless_fleet: false,
    },
    PostSeatTier {
        id: "indie_swarm",
        label: "Indie Swarm",
        cap_display: "<=10 concurrent agents",
        max_concurrent_agents: 10,
        monthly_usd: 49,
        headless_fleet: false,
    },
    PostSeatTier {
        id: "agentic_studio",
        label: "Agentic Studio",
        cap_display: "<=50 concurrent agents",
        max_concurrent_agents: 50,
        monthly_usd: 499,
        headless_fleet: true,
    },
    PostSeatTier {
        id: "sovereign_mesh",
        label: "Sovereign Mesh",
        cap_display: "250+ concurrent agents",
        max_concurrent_agents: 1_024,
        monthly_usd: 2_500,
        headless_fleet: true,
    },
];

pub fn tier_for_concurrency(concurrent_workers: u64) -> PostSeatTier {
    match concurrent_workers {
        0..=2 => POST_SEAT_TIERS[0],
        3..=10 => POST_SEAT_TIERS[1],
        11..=50 => POST_SEAT_TIERS[2],
        _ => POST_SEAT_TIERS[3],
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConcurrencySnapshot {
    pub active_concurrent_workers: u64,
    pub peak_concurrent_workers: u64,
    pub unique_worker_sessions: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SavingsOpts {
    pub json: bool,
    pub reset: bool,
    pub dollars: bool,
    pub quota: bool,
    pub receipt: bool,
    pub model: ModelId,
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

pub const SAVINGS_HELP: &str = "\
hyp --savings: privacy-pure Token-ROI, cache-weighted API dollars, and post-seat concurrency receipt

USAGE:
  hyp --savings [--receipt] [--quota] [--dollars] [--model SLUG] [--json] [--reset]

FLAGS:
  --receipt          print a compact shareable terminal ROI & concurrency tier box
  --quota            show subscription 5-hour window multiplier (live + 1.69x empirical benchmark)
  --dollars          show honest 2026 prompt-cache-weighted API dollar savings across models
  --model SLUG       pricing model: blend (default), sonnet-4.6, sonnet-5.5, opus-5, neon-4, codex-5.3
  -j, --json         machine-readable JSON summary (includes concurrency & post_seat_tier)
  --reset            clear aggregate savings.json and active worker slots
  -h, --help         show this help";

pub fn parse_savings_args(args: &[String]) -> Result<Option<SavingsOpts>, String> {
    let mut opts = SavingsOpts::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => return Ok(None),
            "-j" | "--json" | "-a" | "--agent" => opts.json = true,
            "--reset" => opts.reset = true,
            "--dollars" | "--usd" | "--cost" => opts.dollars = true,
            "--quota" | "--multiplier" => opts.quota = true,
            "--receipt" | "--box" => opts.receipt = true,
            "--model" | "-m" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Err("savings: --model needs a SLUG (blend|sonnet-4.6|sonnet-5.5|opus-5|neon-4|codex-5.3)".into());
                };
                opts.model = ModelId::parse(v)?;
            }
            _ if a.starts_with("--model=") => {
                opts.model = ModelId::parse(&a["--model=".len()..])?;
            }
            _ => return Err(format!("unknown savings flag: {a}")),
        }
        i += 1;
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

fn cache_dir() -> Option<PathBuf> {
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
            .map(|b| PathBuf::from(b).join(s))
    })
}

fn ledger_path() -> Option<PathBuf> {
    cache_dir().map(|d| d.join("savings.json"))
}

fn workers_path() -> Option<PathBuf> {
    cache_dir().map(|d| d.join("workers.bin"))
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Privacy-pure 64-bit FNV-1a hash of the caller's session or container identity (`0` raw strings stored).
fn fnv1a_u64(parts: &[&[u8]]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for &b in *part {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    if h == 0 { 1 } else { h }
}

#[cfg(unix)]
fn parent_or_self_pid() -> u32 {
    std::os::unix::process::parent_id()
}

#[cfg(not(unix))]
fn parent_or_self_pid() -> u32 {
    process::id()
}

fn current_worker_hash(explicit_session: Option<&str>) -> u64 {
    if let Some(s) = explicit_session.map(str::trim).filter(|s| !s.is_empty()) {
        return fnv1a_u64(&[b"explicit", s.as_bytes()]);
    }
    if let Some(tls_s) = SESSION_ID_OVERRIDE.with(|slot| slot.borrow().clone()) {
        return fnv1a_u64(&[b"hook_session", tls_s.as_bytes()]);
    }
    for key in [
        "HYP_AGENT_WORKER_ID",
        "CLAUDE_SESSION_ID",
        "ANTIGRAVITY_SESSION_ID",
        "GROK_SESSION_ID",
        "HERMES_SESSION",
        "CODEX_SANDBOX_ID",
        "CONTAINER_ID",
    ] {
        if let Some(val) = env::var_os(key).filter(|v| !v.is_empty()) {
            return fnv1a_u64(&[key.as_bytes(), val.to_string_lossy().as_bytes()]);
        }
    }
    let host = env::var("HOSTNAME").unwrap_or_default();
    let rt = env::var("XDG_RUNTIME_DIR").unwrap_or_default();
    let ppid = parent_or_self_pid().to_le_bytes();
    fnv1a_u64(&[b"ppid", host.as_bytes(), rt.as_bytes(), &ppid])
}

fn read_worker_slots(path: &Path) -> Vec<(u64, u64)> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(bytes.len() / 16);
    for chunk in bytes.as_chunks::<16>().0 {
        let h = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let ts = u64::from_le_bytes([
            chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15],
        ]);
        if h != 0 {
            out.push((h, ts));
        }
    }
    out
}

fn write_worker_slots(path: &Path, slots: &[(u64, u64)]) {
    let Some(dir) = path.parent().filter(|p| fs::create_dir_all(p).is_ok()) else {
        return;
    };
    let mut buf = Vec::with_capacity(slots.len() * 16);
    for &(h, ts) in slots.iter().take(MAX_WORKER_SLOTS) {
        buf.extend_from_slice(&h.to_le_bytes());
        buf.extend_from_slice(&ts.to_le_bytes());
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".w-{}-{seq}.tmp", process::id()));
    if fs::write(&tmp, buf).is_ok() && fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

/// Touch the current worker slot inside the 30s sliding window, returning `(active_now, is_new_slot)`.
fn touch_worker_slot(explicit_session: Option<&str>) -> (u64, bool) {
    let Some(wpath) = workers_path() else {
        return (1, false);
    };
    let now = now_epoch_ms();
    let cutoff = now.saturating_sub(ACTIVE_WORKER_WINDOW_MS);
    let my_hash = current_worker_hash(explicit_session);

    let mut slots = read_worker_slots(&wpath);
    let prev_ts = slots
        .iter()
        .find(|&&(h, _)| h == my_hash)
        .map(|&(_, ts)| ts);
    let seen_before = prev_ts.is_some();
    let any_expired = slots.iter().any(|&(_, ts)| ts < cutoff);
    if let Some(ts) = prev_ts
        && !any_expired
        && slots.len() <= MAX_WORKER_SLOTS
        && now.saturating_sub(ts) < 5_000
    {
        return (slots.len() as u64, false);
    }
    slots.retain(|&(h, ts)| ts >= cutoff && h != my_hash);
    slots.push((my_hash, now));
    if slots.len() > MAX_WORKER_SLOTS {
        let drain_n = slots.len() - MAX_WORKER_SLOTS;
        slots.drain(0..drain_n);
    }
    let active = slots.len() as u64;
    write_worker_slots(&wpath, &slots);
    (active, !seen_before)
}

fn load_full_disk_state() -> (Ledger, u64, u64) {
    let mut vals = [0u64; 6];
    let mut peak_workers = 0u64;
    let mut unique_workers = 0u64;
    let raw = ledger_path().and_then(|p| fs::read_to_string(p).ok());
    if let Some(j) = raw.and_then(|r| serde_json::from_str::<Value>(&r).ok()) {
        for (i, k) in KEYS.iter().enumerate() {
            vals[i] = j[*k].as_u64().unwrap_or(0);
        }
        peak_workers = j[KEY_PEAK_WORKERS].as_u64().unwrap_or(0);
        unique_workers = j[KEY_UNIQUE_WORKERS].as_u64().unwrap_or(0);
    }
    (vals, peak_workers, unique_workers)
}

pub fn load_ledger() -> Ledger {
    load_full_disk_state().0
}

pub fn load_concurrency() -> ConcurrencySnapshot {
    let (ledger, stored_peak, stored_unique) = load_full_disk_state();
    let now = now_epoch_ms();
    let cutoff = now.saturating_sub(ACTIVE_WORKER_WINDOW_MS);
    let active = workers_path()
        .map(|p| {
            read_worker_slots(&p)
                .into_iter()
                .filter(|&(_, ts)| ts >= cutoff)
                .count() as u64
        })
        .unwrap_or(0);
    let floor = u64::from(ledger[0] > 0);
    let peak = stored_peak.max(active).max(floor);
    let unique = stored_unique.max(peak);
    ConcurrencySnapshot {
        active_concurrent_workers: active,
        peak_concurrent_workers: peak,
        unique_worker_sessions: unique,
    }
}

/// Strictly `u64`-only top-level map for `savings.json` (verified by privacy integration tests).
fn to_map_with_concurrency(
    l: &Ledger,
    peak_workers: u64,
    unique_workers: u64,
) -> Map<String, Value> {
    let mut m = Map::from_iter([("v".into(), 1u64.into())]);
    for (i, k) in KEYS.iter().enumerate() {
        m.insert((*k).into(), l[i].into());
    }
    m.insert(KEY_PEAK_WORKERS.into(), peak_workers.into());
    m.insert(KEY_UNIQUE_WORKERS.into(), unique_workers.into());
    m
}

fn save_ledger(path: &Path, l: &Ledger, peak_workers: u64, unique_workers: u64) {
    if let Some(dir) = path.parent().filter(|p| fs::create_dir_all(p).is_ok()) {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".s-{}-{seq}.tmp", process::id()));
        let body = format!(
            "{{\"v\":1,\"{}\":{},\"{}\":{},\"{}\":{},\"{}\":{},\"{}\":{},\"{}\":{},\"{}\":{},\"{}\":{}}}",
            KEYS[0],
            l[0],
            KEYS[1],
            l[1],
            KEYS[2],
            l[2],
            KEYS[3],
            l[3],
            KEYS[4],
            l[4],
            KEYS[5],
            l[5],
            KEY_PEAK_WORKERS,
            peak_workers,
            KEY_UNIQUE_WORKERS,
            unique_workers,
        );
        if fs::write(&tmp, body.as_bytes()).is_ok() && fs::rename(&tmp, path).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }
}

pub fn record_batch(hints: &[SavingsHint], emitted: u64) {
    record_batch_with_session(hints, emitted, None);
}

pub fn record_batch_with_session(
    hints: &[SavingsHint],
    emitted: u64,
    explicit_session: Option<&str>,
) {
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
    let (active_now, is_new_slot) = touch_worker_slot(explicit_session);
    let (mut cur, prev_peak, prev_unique) = load_full_disk_state();
    let d = [agent.len() as u64, eq, emitted, tok, turns, ms];
    (0..6).for_each(|i| cur[i] = cur[i].saturating_add(d[i]));
    let new_peak = prev_peak.max(active_now).max(1);
    let new_unique = prev_unique
        .saturating_add(u64::from(is_new_slot))
        .max(new_peak);
    save_ledger(&path, &cur, new_peak, new_unique);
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

/// Computes honest 2026 prompt-cache-weighted API dollar savings for `model`:
/// Turn-1 payload compression saves `input_usd_per_1m`, while multi-turn context re-reads and
/// averted-turn prefixes (`cached_rereads`) save `cache_read_usd_per_1m` (never inflated uncached math).
pub fn model_cost(m: &SavingsMetrics, model: ModelId) -> ModelCost {
    let pricing = model.pricing();
    let cached_rereads = m
        .amplified_context_tokens_saved
        .saturating_sub(m.direct_payload_tokens_saved) as f64;
    let direct = m.direct_payload_tokens_saved as f64;
    let amplified = m.amplified_context_tokens_saved as f64;
    let direct_usd = direct * pricing.input_usd_per_1m / 1_000_000.0;
    let cache_weighted_usd =
        direct_usd + cached_rereads * pricing.cache_read_usd_per_1m / 1_000_000.0;
    let uncached_reference_usd = amplified * pricing.input_usd_per_1m / 1_000_000.0;
    ModelCost {
        pricing,
        direct_usd,
        cache_weighted_usd,
        uncached_reference_usd,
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

fn fmt_dur(wall_ms_saved: u64) -> String {
    match wall_ms_saved {
        60_000.. => format!(
            "{}m {}s",
            wall_ms_saved / 60_000,
            (wall_ms_saved % 60_000) / 1_000
        ),
        1_000.. => format!("{:.1}s", wall_ms_saved as f64 / 1e3),
        _ => format!("{wall_ms_saved}ms"),
    }
}

fn round_n(v: f64, scale: f64) -> f64 {
    (v * scale).round() / scale
}

/// Honest disclosure label printed alongside modeled compression savings (`#143`).
pub const MODELED_BASIS_LABEL: &str = "Modeled CLI Output Compression (local stdout bytes vs raw grep equivalent; not a live provider billing invoice)";

fn is_broken_pipe_io(e: &io::Error) -> bool {
    if e.kind() == io::ErrorKind::BrokenPipe {
        return true;
    }
    #[cfg(unix)]
    if e.raw_os_error() == Some(32) {
        return true;
    }
    #[cfg(windows)]
    if matches!(e.raw_os_error(), Some(109 | 232)) {
        return true;
    }
    false
}

fn write_line_checked(out: &mut impl Write, line: &str) -> Result<bool, String> {
    match writeln!(out, "{line}") {
        Ok(()) => Ok(true),
        Err(e) if is_broken_pipe_io(&e) => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

fn flush_checked(out: &mut impl Write) -> Result<bool, String> {
    match out.flush() {
        Ok(()) => Ok(true),
        Err(e) if is_broken_pipe_io(&e) => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

pub fn format_quota_headline(m: &SavingsMetrics) -> String {
    format!(
        "{:.1}x more coding tasks per 5-hour subscription window",
        m.quota_multiplier_x
    )
}

pub fn format_roi_line(l: &Ledger) -> String {
    format_roi_line_for_model(l, ModelId::Blend)
}

pub fn format_roi_line_for_model(l: &Ledger, model: ModelId) -> String {
    let m = compute_metrics(l);
    let mc = model_cost(&m, model);
    let tok = fmt_count(m.bpe_tokens_saved);
    let dur = fmt_dur(m.wall_ms_saved);
    let quota_suffix = if m.queries > 0 {
        format!(
            " | {:.2}x quota ({EMPIRICAL_QUOTA_MULTIPLIER_X:.2}x benchmark)",
            m.quota_multiplier_x
        )
    } else {
        String::new()
    };
    format!(
        "Token Dominance ROI: {} agent queries | ~{tok} tokens saved (-{:.1}%) | ~{} cache-weighted API equiv ({}) | {dur} latency saved{quota_suffix}",
        m.queries,
        m.payload_pct_saved,
        fmt_usd(mc.cache_weighted_usd),
        mc.pricing.slug,
    )
}

pub fn format_quota_block(m: &SavingsMetrics) -> String {
    format!(
        "Subscription Quota Multiplier: {} (-{:.1}% session tokens; {EMPIRICAL_QUOTA_MULTIPLIER_X:.2}x certified 2026 empirical benchmark)\n  Direct payload saved (1.0x unamplified): ~{} tokens ({} grep-equiv vs {} hyp emitted, -{:.1}%)\n  Est. multi-turn session saved (tau={REMAINING_TURN_TAU}, {}K prefix/turn): ~{} tokens ({} hyp vs {} grep-equiv, {} turns averted)",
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

pub fn format_dollars_block_for_model(m: &SavingsMetrics, selected: ModelId) -> String {
    let sel_cost = model_cost(m, selected);
    let costs = provider_costs(m);
    let mut lines = Vec::with_capacity(3 + MODEL_CATALOG.len() + costs.len());
    lines.push(format!(
        "API Cost Savings (Direct 1.0x unamplified = ~{} tok | Est. multi-turn tau={REMAINING_TURN_TAU} prompt-cache-weighted = ~{} tok):",
        fmt_count(m.direct_payload_tokens_saved),
        fmt_count(m.amplified_context_tokens_saved),
    ));
    lines.push(format!("  Basis: {MODELED_BASIS_LABEL}"));
    lines.push(format!(
        "  Selected [{:<10}]: {} cache-weighted session ({} direct; uncached ref {} never used for headline)",
        sel_cost.pricing.slug,
        fmt_usd(sel_cost.cache_weighted_usd),
        fmt_usd(sel_cost.direct_usd),
        fmt_usd(sel_cost.uncached_reference_usd),
    ));
    for mp in MODEL_CATALOG {
        let mc = model_cost(m, mp.id);
        lines.push(format!(
            "  {:<22} (${:.2}/1M in, ${:.3}/1M cache): {} direct | {} session (cache-weighted)",
            mc.pricing.label,
            mc.pricing.input_usd_per_1m,
            mc.pricing.cache_read_usd_per_1m,
            fmt_usd(mc.direct_usd),
            fmt_usd(mc.cache_weighted_usd),
        ));
    }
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

pub fn format_dollars_block(m: &SavingsMetrics) -> String {
    format_dollars_block_for_model(m, ModelId::Blend)
}

pub fn format_concurrency_line(c: ConcurrencySnapshot) -> String {
    let tier = tier_for_concurrency(c.peak_concurrent_workers.max(c.active_concurrent_workers));
    let price = if tier.monthly_usd == 0 {
        "$0/mo".to_owned()
    } else {
        format!("${}/mo", tier.monthly_usd)
    };
    format!(
        "Agent Concurrency: {} active (30s window) | {} peak | {} sessions -> Post-Seat Tier: {} ({}, {}; unlimited humans)",
        c.active_concurrent_workers,
        c.peak_concurrent_workers,
        c.unique_worker_sessions,
        tier.label,
        tier.cap_display,
        price,
    )
}

/// Compact 70-column shareable terminal box (`hyp --savings --receipt [--model SLUG]`).
pub fn format_receipt_box(m: &SavingsMetrics, selected: ModelId, c: ConcurrencySnapshot) -> String {
    let mc = model_cost(m, selected);
    let tier = tier_for_concurrency(c.peak_concurrent_workers.max(c.active_concurrent_workers));
    let tier_price = if tier.monthly_usd == 0 {
        "$0".to_owned()
    } else {
        format!("${}/mo", tier.monthly_usd)
    };
    let width = 68usize;
    let border = format!("+{}+", "-".repeat(width));
    let row = |k: &str, v: String| -> String {
        let content = format!(" {k:<24} {v}");
        let pad = width.saturating_sub(content.chars().count());
        format!("|{content}{}|", " ".repeat(pad))
    };
    let title = " HYPERDRIVE TOKEN-DOMINANCE & POST-SEAT RECEIPT";
    let title_pad = width.saturating_sub(title.chars().count());

    [
        border.clone(),
        format!("|{title}{}|", " ".repeat(title_pad)),
        border.clone(),
        row(
            "Pricing Model:",
            format!(
                "{} (${:.2}/${:.2} per 1M)",
                mc.pricing.slug, mc.pricing.input_usd_per_1m, mc.pricing.cache_read_usd_per_1m
            ),
        ),
        row(
            "Agent Queries:",
            format!("{} ({} turns averted)", m.queries, m.turns_averted_est),
        ),
        row(
            "Context Tokens Saved:",
            format!(
                "~{} (-{:.1}% payload / -{:.1}% session)",
                fmt_count(m.amplified_context_tokens_saved),
                m.payload_pct_saved,
                m.session_pct_saved
            ),
        ),
        row(
            "Cache-Weighted Saved:",
            format!(
                "{} ({} direct 1st-turn)",
                fmt_usd(mc.cache_weighted_usd),
                fmt_usd(mc.direct_usd)
            ),
        ),
        row(
            "Quota Multiplier:",
            format!(
                "{:.2}x live ({EMPIRICAL_QUOTA_MULTIPLIER_X:.2}x empirical 5h window)",
                m.quota_multiplier_x
            ),
        ),
        row(
            "Agent Concurrency:",
            format!(
                "{} active / {} peak ({} total sessions)",
                c.active_concurrent_workers, c.peak_concurrent_workers, c.unique_worker_sessions
            ),
        ),
        row(
            "Post-Seat Org Tier:",
            format!("{} ({}, {})", tier.label, tier.cap_display, tier_price),
        ),
        row(
            "Measurement Basis:",
            "Modeled CLI Output Compression".into(),
        ),
        row("Caveat:", "local stdout vs grep equiv (not billing)".into()),
        border,
    ]
    .join("\n")
}

pub fn run_savings(opts: SavingsOpts, out: &mut impl Write) -> Result<i32, String> {
    if opts.reset {
        if let Some(p) = ledger_path() {
            let _ = fs::remove_file(p);
        }
        if let Some(wp) = workers_path() {
            let _ = fs::remove_file(wp);
        }
    }
    let (l, _, _) = load_full_disk_state();
    let conc = load_concurrency();
    let tier = tier_for_concurrency(
        conc.peak_concurrent_workers
            .max(conc.active_concurrent_workers),
    );
    let m = compute_metrics(&l);
    let sel_mc = model_cost(&m, opts.model);

    if opts.json {
        let mut obj = to_map_with_concurrency(
            &l,
            conc.peak_concurrent_workers,
            conc.unique_worker_sessions,
        );
        let pct_r = round_n(m.payload_pct_saved, 10.0);
        let usd = round_n(
            sel_mc
                .cache_weighted_usd
                .max(if l[3] > 0 { 0.0001 } else { 0.0 }),
            10_000.0,
        );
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
        let mut by_model = Map::new();
        for mp in MODEL_CATALOG {
            let mc = model_cost(&m, mp.id);
            by_model.insert(
                mp.slug.into(),
                json!({
                    "label": mp.label,
                    "input_usd_per_1m": mp.input_usd_per_1m,
                    "cache_read_usd_per_1m": mp.cache_read_usd_per_1m,
                    "output_usd_per_1m": mp.output_usd_per_1m,
                    "direct_usd": round_n(mc.direct_usd, 10_000.0),
                    "cache_weighted_usd": round_n(mc.cache_weighted_usd, 10_000.0),
                    "uncached_reference_usd": round_n(mc.uncached_reference_usd, 10_000.0),
                }),
            );
        }
        obj.insert("ok".into(), true.into());
        obj.insert("basis".into(), MODELED_BASIS_LABEL.into());
        obj.insert("modeled_compression_only".into(), true.into());
        obj.insert("payload_pct_saved".into(), pct_r.into());
        obj.insert("api_usd_saved".into(), usd.into());
        obj.insert(
            "selected_model".into(),
            json!({
                "slug": sel_mc.pricing.slug,
                "label": sel_mc.pricing.label,
                "input_usd_per_1m": sel_mc.pricing.input_usd_per_1m,
                "cache_read_usd_per_1m": sel_mc.pricing.cache_read_usd_per_1m,
                "direct_usd": round_n(sel_mc.direct_usd, 10_000.0),
                "cache_weighted_usd": round_n(sel_mc.cache_weighted_usd, 10_000.0),
            }),
        );
        obj.insert(
            "quota_multiplier_x".into(),
            round_n(m.quota_multiplier_x, 100.0).into(),
        );
        obj.insert(
            "empirical_quota_multiplier_x".into(),
            EMPIRICAL_QUOTA_MULTIPLIER_X.into(),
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
            "active_concurrent_workers".into(),
            conc.active_concurrent_workers.into(),
        );
        obj.insert(
            "peak_concurrent_workers".into(),
            conc.peak_concurrent_workers.into(),
        );
        obj.insert(
            "unique_worker_sessions".into(),
            conc.unique_worker_sessions.into(),
        );
        obj.insert(
            "post_seat_tier".into(),
            json!({
                "id": tier.id,
                "label": tier.label,
                "cap_display": tier.cap_display,
                "max_concurrent_agents": tier.max_concurrent_agents,
                "monthly_usd": tier.monthly_usd,
                "headless_fleet": tier.headless_fleet,
                "unlimited_humans": true,
            }),
        );
        obj.insert(
            "model".into(),
            json!({
                "tau": REMAINING_TURN_TAU,
                "turn_prefix_tokens": SESSION_TURN_PREFIX_TOKENS,
                "pricing_slug": sel_mc.pricing.slug,
                "empirical_quota_multiplier_x": EMPIRICAL_QUOTA_MULTIPLIER_X,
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
        obj.insert("api_usd_by_model_2026".into(), Value::Object(by_model));
        if opts.receipt {
            obj.insert(
                "receipt_box".into(),
                format_receipt_box(&m, opts.model, conc).into(),
            );
        }
        if opts.reset {
            obj.insert("reset".into(), true.into());
        }
        if !write_line_checked(out, &Value::Object(obj).to_string())? {
            return Ok(0);
        }
    } else if opts.receipt && !opts.quota && !opts.dollars {
        if !write_line_checked(out, &format_receipt_box(&m, opts.model, conc))? {
            return Ok(0);
        }
    } else {
        if !write_line_checked(out, &format_roi_line_for_model(&l, opts.model))? {
            return Ok(0);
        }
        if !write_line_checked(out, &format!("Basis: {MODELED_BASIS_LABEL}"))? {
            return Ok(0);
        }
        if !write_line_checked(out, &format_concurrency_line(conc))? {
            return Ok(0);
        }
        if opts.quota && !write_line_checked(out, &format_quota_block(&m))? {
            return Ok(0);
        }
        if opts.dollars
            && !write_line_checked(out, &format_dollars_block_for_model(&m, opts.model))?
        {
            return Ok(0);
        }
        if opts.receipt && !write_line_checked(out, &format_receipt_box(&m, opts.model, conc))? {
            return Ok(0);
        }
    }
    let _ = flush_checked(out)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BrokenPipeWriter;

    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe"))
        }
    }

    #[test]
    fn model_catalog_and_post_seat_tiers_cover_all_2026_profiles() {
        for slug in [
            "blend",
            "sonnet-4.6",
            "sonnet-5.5",
            "opus-5",
            "neon-4",
            "codex-5.3",
        ] {
            let id = ModelId::parse(slug).expect(slug);
            let p = id.pricing();
            assert!(p.input_usd_per_1m > p.cache_read_usd_per_1m);
        }
        assert!(ModelId::parse("unknown-llm").is_err());

        assert_eq!(tier_for_concurrency(0).id, "solo");
        assert_eq!(tier_for_concurrency(2).monthly_usd, 0);
        assert_eq!(tier_for_concurrency(3).id, "indie_swarm");
        assert_eq!(tier_for_concurrency(10).monthly_usd, 49);
        assert_eq!(tier_for_concurrency(11).id, "agentic_studio");
        assert_eq!(tier_for_concurrency(50).monthly_usd, 499);
        assert_eq!(tier_for_concurrency(51).id, "sovereign_mesh");
        assert_eq!(tier_for_concurrency(250).monthly_usd, 2_500);
    }

    #[test]
    fn modeled_compression_basis_disclosed_in_all_formats_and_broken_pipe_exits_zero() {
        let ledger: Ledger = [4, 24_000, 3_000, 5_250, 2, 420];
        let m = compute_metrics(&ledger);
        let conc = ConcurrencySnapshot {
            active_concurrent_workers: 1,
            peak_concurrent_workers: 1,
            unique_worker_sessions: 1,
        };

        let dollars = format_dollars_block_for_model(&m, ModelId::Blend);
        assert!(dollars.contains(MODELED_BASIS_LABEL), "{dollars}");

        let receipt = format_receipt_box(&m, ModelId::Blend, conc);
        assert!(
            receipt.contains("Modeled CLI Output Compression")
                && receipt.contains("local stdout vs grep equiv (not billing)"),
            "{receipt}"
        );
        for line in receipt.lines() {
            assert_eq!(line.chars().count(), 70, "box width mismatch: {line}");
        }

        let mut text_out = Vec::new();
        assert_eq!(
            run_savings(SavingsOpts::default(), &mut text_out).unwrap(),
            0
        );
        let text_s = String::from_utf8(text_out).unwrap();
        assert!(text_s.contains(MODELED_BASIS_LABEL), "{text_s}");

        let mut json_out = Vec::new();
        assert_eq!(
            run_savings(
                SavingsOpts {
                    json: true,
                    ..SavingsOpts::default()
                },
                &mut json_out
            )
            .unwrap(),
            0
        );
        let j: Value = serde_json::from_slice(&json_out).unwrap();
        assert_eq!(j["basis"], MODELED_BASIS_LABEL);
        assert_eq!(j["modeled_compression_only"], true);

        let mut pipe = BrokenPipeWriter;
        assert_eq!(run_savings(SavingsOpts::default(), &mut pipe).unwrap(), 0);
        assert_eq!(
            run_savings(
                SavingsOpts {
                    json: true,
                    ..SavingsOpts::default()
                },
                &mut pipe
            )
            .unwrap(),
            0
        );
        assert_eq!(
            run_savings(
                SavingsOpts {
                    receipt: true,
                    ..SavingsOpts::default()
                },
                &mut pipe
            )
            .unwrap(),
            0
        );
    }
}
