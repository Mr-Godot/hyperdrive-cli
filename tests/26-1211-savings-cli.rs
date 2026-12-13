//! End-to-end integration tests for `EXP-W20-4` (`hyp savings` privacy-pure Token-ROI meter):
//! 1. Zero agent stdout overhead: byte-for-byte identical output vs `HYP_NO_SAVINGS=1`.
//! 2. Zero private strings on disk: `savings.json` persists ONLY aggregate integer counters.
//! 3. Accurate monotonic accumulation across `g`, `slice`, `patch`, and `+` compound chains, plus
//!    `--json`, human summary formatting, and `--reset`.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::Instant;

const AGENT_VARS: [&str; 16] = [
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "ANTIGRAVITY_AGENT",
    "ANTIGRAVITY_CLI",
    "GEMINI_CLI",
    "GROK_CLI",
    "GROK_AGENT",
    "GROK_SESSION_ID",
    "CODEX_SANDBOX",
    "CODEX_ENV",
    "HERMES_SESSION",
    "OPENCODE",
    "OMP_AGENT",
    "PI_AGENT",
    "CURSOR_AGENT",
    "AIDER",
];

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hd-w20-savings-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(fs::canonicalize(&dir).unwrap())
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    fn path(&self, rel: &str) -> String {
        self.0
            .join(rel)
            .to_string_lossy()
            .trim_end_matches('/')
            .to_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hyp_run(cache_dir: &PathBuf, no_savings: bool, agent: bool, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("XDG_CACHE_HOME", cache_dir)
        .env("HYPERDRIVE_SOCK", "/tmp/no-such-hd-w20-savings.sock")
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYP_NO_SAVINGS")
        .stdin(Stdio::null());
    for v in AGENT_VARS {
        cmd.env_remove(v);
    }
    if agent {
        cmd.env("CLAUDECODE", "1");
    }
    if no_savings {
        cmd.env("HYP_NO_SAVINGS", "1");
    }
    cmd.output().expect("run hyp")
}

#[test]
fn savings_adds_zero_agent_bytes_persists_no_private_strings_and_resets_cleanly() {
    let f = Fixture::new("roi");
    let cache_on = f.0.join("cache_on");
    let cache_off = f.0.join("cache_off");
    fs::create_dir_all(&cache_on).unwrap();
    fs::create_dir_all(&cache_off).unwrap();

    let secret_marker = "CONFIDENTIAL_CUSTOMER_PATTERN_987654";
    f.write(
        "secret_repo_dir/private_billing.rs",
        &format!(
            "pub fn process_billing(amt: u64) -> u64 {{\n    // {secret_marker}\n    amt * 2\n}}\n"
        ),
    );
    f.write(
        "secret_repo_dir/caller.rs",
        "pub fn run() -> u64 { process_billing(21) }\n",
    );
    let scope = f.path("secret_repo_dir");
    let file = f.path("secret_repo_dir/private_billing.rs");
    let target_slice = format!("{file}#process_billing");

    // 1. Agent stdout MUST be byte-for-byte identical whether savings telemetry is enabled or off.
    let g_on = hyp_run(&cache_on, false, true, &["g", secret_marker, &scope]);
    let g_off = hyp_run(&cache_off, true, true, &["g", secret_marker, &scope]);
    assert_eq!(g_on.status.code(), Some(0));
    assert_eq!(g_on.stdout, g_off.stdout, "agent stdout must not change");
    assert!(!cache_off.join("hyperdrive/savings.json").exists());

    // 2. Run `slice`, `+` compound `-c --sizes`, and `patch` to verify multi-command tracking.
    let s_on = hyp_run(&cache_on, false, true, &["slice", &target_slice]);
    let s_off = hyp_run(&cache_off, true, true, &["slice", &target_slice]);
    assert_eq!(s_on.status.code(), Some(0));
    assert_eq!(s_on.stdout, s_off.stdout);

    let cmp_on = hyp_run(
        &cache_on,
        false,
        true,
        &["g", "-c", "process_billing", &scope, "+", "sizes"],
    );
    assert_eq!(cmp_on.status.code(), Some(0));

    let p_on = hyp_run(
        &cache_on,
        false,
        true,
        &[
            "patch",
            &file,
            "1-1",
            "--content",
            "pub fn process_billing(amt: u64, fee: u64) -> u64 {",
        ],
    );
    assert_eq!(p_on.status.code(), Some(0));

    // 3. Privacy audit on `savings.json`: ONLY aggregate integer keys, ZERO paths/queries/patterns!
    let ledger_path = cache_on.join("hyperdrive/savings.json");
    assert!(ledger_path.is_file(), "savings.json must exist");
    let raw_ledger = fs::read_to_string(&ledger_path).unwrap();
    for forbidden in [
        secret_marker,
        "secret_repo_dir",
        "private_billing",
        "process_billing",
        "caller",
        "hd-w20-savings",
    ] {
        assert!(
            !raw_ledger.contains(forbidden),
            "forbidden string '{forbidden}' leaked into savings.json: {raw_ledger}"
        );
    }
    let disk: Value = serde_json::from_str(&raw_ledger).unwrap();
    let obj = disk.as_object().unwrap();
    for (k, v) in obj {
        assert!(
            v.is_u64(),
            "only unsigned integer fields allowed in ledger: {k}={v}"
        );
    }
    assert!(disk["queries"].as_u64().unwrap() >= 5, "{disk}");
    assert!(disk["bpe_tokens_saved"].as_u64().unwrap() > 0, "{disk}");
    assert!(disk["extra_turns_avoided"].as_u64().unwrap() > 0, "{disk}");

    // 4. Verify `hyp savings --json`, default human summary, `--quota`, `--dollars`, and combined.
    let rep_json = hyp_run(&cache_on, false, false, &["savings", "--json"]);
    assert_eq!(rep_json.status.code(), Some(0));
    let j: Value = serde_json::from_slice(&rep_json.stdout).unwrap();
    assert_eq!(j["ok"], true);
    assert_eq!(j["queries"], disk["queries"]);
    assert!(j["api_usd_saved"].as_f64().unwrap() > 0.0, "{j}");
    let hyp_sess = j["hyp_session_tokens"].as_u64().unwrap();
    let grep_sess = j["grep_equiv_session_tokens"].as_u64().unwrap();
    let amp_saved = j["amplified_context_tokens_saved"].as_u64().unwrap();
    let mult = j["quota_multiplier_x"].as_f64().unwrap();
    assert!(hyp_sess > 0 && grep_sess > hyp_sess, "{j}");
    assert_eq!(amp_saved, grep_sess - hyp_sess, "{j}");
    let expected_mult = ((grep_sess as f64 / hyp_sess as f64) * 100.0).round() / 100.0;
    assert!(
        (mult - expected_mult).abs() < 1e-9 && mult > 1.0,
        "quota_multiplier_x={mult} vs expected={expected_mult}: {j}"
    );
    assert!(
        j["quota_headline"]
            .as_str()
            .unwrap()
            .contains("more coding tasks per 5-hour subscription window"),
        "{j}"
    );
    for key in [
        "est_api_usd_saved_sonnet",
        "est_api_usd_saved_opus",
        "est_api_usd_saved_gemini",
        "est_api_usd_saved_grok",
    ] {
        assert!(j[key].as_f64().unwrap() > 0.0, "{key} missing/zero: {j}");
    }
    let providers = j["api_usd_by_provider"].as_object().unwrap();
    for pid in ["claude_sonnet", "claude_opus", "gemini_pro", "grok"] {
        let p = &providers[pid];
        let direct = p["direct_usd"].as_f64().unwrap();
        let session = p["session_usd"].as_f64().unwrap();
        let uncached = p["uncached_session_usd"].as_f64().unwrap();
        assert!(
            direct >= 0.0 && session >= direct && uncached >= session && session > 0.0,
            "provider {pid} invariant failed: {p}"
        );
    }

    let rep_human = hyp_run(&cache_on, false, false, &["--savings"]);
    let h_txt = String::from_utf8_lossy(&rep_human.stdout);
    assert!(h_txt.starts_with("Token Dominance ROI: "), "{h_txt}");
    assert!(h_txt.contains("tokens saved"), "{h_txt}");
    assert!(h_txt.contains("API equiv"), "{h_txt}");
    assert!(h_txt.contains("x quota"), "{h_txt}");

    let rep_quota = hyp_run(&cache_on, false, false, &["savings", "--quota"]);
    assert_eq!(rep_quota.status.code(), Some(0));
    let q_txt = String::from_utf8_lossy(&rep_quota.stdout);
    assert!(
        q_txt.contains("Subscription Quota Multiplier: ")
            && q_txt.contains("more coding tasks per 5-hour subscription window")
            && q_txt.contains("Direct payload saved (1.0x unamplified):")
            && q_txt.contains("Est. multi-turn session saved (tau=4"),
        "{q_txt}"
    );

    let rep_dollars = hyp_run(&cache_on, false, false, &["savings", "--dollars"]);
    assert_eq!(rep_dollars.status.code(), Some(0));
    let d_txt = String::from_utf8_lossy(&rep_dollars.stdout);
    for expected in [
        "API Cost Savings (Direct 1.0x unamplified",
        "Claude Sonnet",
        "Claude Opus",
        "Gemini Pro",
        "Grok",
        "direct |",
        "session |",
        "uncached",
    ] {
        assert!(
            d_txt.contains(expected),
            "missing '{expected}' in:\n{d_txt}"
        );
    }

    let rep_both = hyp_run(
        &cache_on,
        false,
        false,
        &["savings", "--quota", "--dollars"],
    );
    assert_eq!(rep_both.status.code(), Some(0));
    let b_txt = String::from_utf8_lossy(&rep_both.stdout);
    assert!(
        b_txt.contains("Subscription Quota Multiplier:") && b_txt.contains("API Cost Savings"),
        "{b_txt}"
    );
    assert_eq!(
        b_txt.matches("Token Dominance ROI:").count(),
        1,
        "headline must print once: {b_txt}"
    );

    // 5. Overhead benchmark sanity: verify recording overhead stays negligible.
    let t0 = Instant::now();
    for _ in 0..10 {
        let out = hyp_run(&cache_on, false, true, &["g", "-c", "run", &scope]);
        assert_eq!(out.status.code(), Some(0));
    }
    let avg_ms = t0.elapsed().as_secs_f64() * 100.0;
    assert!(
        avg_ms < 50.0,
        "per-call overhead stayed tight: {avg_ms:.2} ms"
    );

    // 6. Verify `--reset` removes ledger, zeroes stats, and keeps safe 1.0x quota floor.
    let rst = hyp_run(&cache_on, false, false, &["savings", "--reset", "--json"]);
    assert_eq!(rst.status.code(), Some(0));
    let rj: Value = serde_json::from_slice(&rst.stdout).unwrap();
    assert_eq!(rj["reset"], true);
    assert_eq!(rj["queries"], 0);
    assert_eq!(rj["quota_multiplier_x"], 1.0, "{rj}");
    assert_eq!(rj["est_api_usd_saved_sonnet"], 0.0, "{rj}");
    assert!(!ledger_path.exists());

    // 7. Zero-query `--quota --dollars` prints finite 1.0x and $0.00 cleanly.
    let empty_rep = hyp_run(
        &cache_on,
        false,
        false,
        &["savings", "--quota", "--dollars"],
    );
    assert_eq!(empty_rep.status.code(), Some(0));
    let empty_txt = String::from_utf8_lossy(&empty_rep.stdout);
    assert!(
        empty_txt.contains("1.0x more coding tasks per 5-hour subscription window")
            && empty_txt.contains("$0.00 direct | $0.00 session")
            && !empty_txt.contains("NaN")
            && !empty_txt.contains("inf"),
        "{empty_txt}"
    );
}

#[test]
fn savings_quota_math_clamps_degenerate_ledger_and_tracks_exact_ratio() {
    // 1. Zero ledger: 1.0x multiplier, 0 tokens saved, $0.00 across all providers.
    let m0 = hd::savings::compute_metrics(&[0; 6]);
    assert_eq!(m0.quota_multiplier_x, 1.0);
    assert_eq!(m0.amplified_context_tokens_saved, 0);
    assert_eq!(m0.session_pct_saved, 0.0);
    for c in hd::savings::provider_costs(&m0) {
        assert_eq!(c.direct_usd, 0.0);
        assert_eq!(c.session_usd, 0.0);
        assert_eq!(c.uncached_session_usd, 0.0);
    }

    // 2. Degenerate ledger where hyp_emitted > grep_equiv and 0 turns avoided never goes < 1.0x.
    let m_deg = hd::savings::compute_metrics(&[2, 100, 800, 0, 0, 10]);
    assert!(
        m_deg.quota_multiplier_x >= 1.0 && m_deg.quota_multiplier_x.is_finite(),
        "{m_deg:?}"
    );
    assert_eq!(m_deg.direct_payload_tokens_saved, 0);
    assert_eq!(m_deg.amplified_context_tokens_saved, 0);

    // 3. Representative 100-query session (`100` turns averted, `300 KB` grep vs `100 KB` hyp):
    //    hyp_sess = 100*12_000 + 25_000*5 = 1_325_000
    //    grep_sess = 200*12_000 + 75_000*5 = 2_775_000 -> 2.094x
    let m_rep = hd::savings::compute_metrics(&[100, 300_000, 100_000, 210_000, 100, 35_000]);
    assert_eq!(m_rep.direct_payload_tokens_saved, 50_000);
    assert_eq!(m_rep.hyp_session_tokens, 1_325_000);
    assert_eq!(m_rep.grep_equiv_session_tokens, 2_775_000);
    assert_eq!(m_rep.amplified_context_tokens_saved, 1_450_000);
    assert!((m_rep.quota_multiplier_x - (2_775_000.0 / 1_325_000.0)).abs() < 1e-9);
    let costs = hd::savings::provider_costs(&m_rep);
    // Claude Sonnet: direct 50k*$3/1M = $0.15; cached 1.4M*$0.30/1M = $0.42 -> session = $0.57
    assert!((costs[0].direct_usd - 0.15).abs() < 1e-9, "{:?}", costs[0]);
    assert!((costs[0].session_usd - 0.57).abs() < 1e-9, "{:?}", costs[0]);
    // Claude Opus = 5x Claude Sonnet
    assert!((costs[1].session_usd - 2.85).abs() < 1e-9, "{:?}", costs[1]);
}
