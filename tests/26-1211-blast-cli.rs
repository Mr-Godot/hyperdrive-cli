//! Integration checks for `EXP-W19-3`: `hyp blast <Symbol> [PATH] [--depth 1|2]`,
//! bidirectional `DEF` / `IN` / `TEST` / `OUT` impact graph, `>12` caller dir-collapse,
//! `resolution=unique|scoped|ambiguous(N)`, token budget caps, `+ blast` compound sharing,
//! secret redaction, and live `hyperdrive-helper` end-to-end execution.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const AGENT_VARS: [&str; 14] = [
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "ANTIGRAVITY_AGENT",
    "ANTIGRAVITY_CLI",
    "GEMINI_CLI",
    "GROK_CLI",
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
            "hd-blast-{tag}-{}-{}",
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

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn hyp_cmd(sock: &Path, agent_env: bool, extra_env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("HYPERDRIVE_SOCK", sock)
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    if agent_env {
        cmd.env("CLAUDECODE", "1");
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run hyp")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn json_reply(out: &Output) -> Value {
    let s = stdout_str(out);
    serde_json::from_str(s.trim()).unwrap_or_else(|e| panic!("invalid JSON ({e}): {s}"))
}

fn request(sock: &Path, line: &str) -> Option<Value> {
    let mut stream = UnixStream::connect(sock).ok()?;
    stream.write_all(line.as_bytes()).ok()?;
    stream.write_all(b"\n").ok()?;
    stream.flush().ok()?;
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).ok()?;
    serde_json::from_str(reply.trim()).ok()
}

fn seed_chain_repo(f: &Fixture) {
    f.write(
        "crates/wal/src/reconcile.rs",
        "use crate::merkle::quorum_gate::validate_epoch_quorum;\n\npub fn reconcile_wal_checkpoint(epoch: u64, digest: u64) -> bool {\n    let buf = Vec::with_capacity(8);\n    if buf.is_empty() && validate_epoch_quorum(epoch) {\n        return digest > 0;\n    }\n    false\n}\n\n#[cfg(test)]\nmod tests {\n    use super::reconcile_wal_checkpoint;\n\n    #[test]\n    fn inline_cfg_test_wal() {\n        assert!(reconcile_wal_checkpoint(4, 9));\n    }\n}\n",
    );
    f.write(
        "crates/merkle/src/quorum_gate.rs",
        "use crate::crypto::hash::verify_quorum_hash;\n\npub fn validate_epoch_quorum(epoch: u64) -> bool {\n    epoch > 0 && verify_quorum_hash(epoch)\n}\n",
    );
    f.write(
        "crates/crypto/src/hash.rs",
        "pub fn verify_quorum_hash(epoch: u64) -> bool {\n    epoch ^ 0x517cc1b7 != 0\n}\n",
    );
    f.write(
        "crates/rpc/src/handler.rs",
        "use crate::wal::reconcile::reconcile_wal_checkpoint;\n\npub fn handle_rpc(epoch: u64) -> bool {\n    reconcile_wal_checkpoint(epoch, 11)\n}\n",
    );
    f.write(
        "crates/node/src/boot.rs",
        "use crate::wal::reconcile::reconcile_wal_checkpoint;\n\npub fn boot_wal() -> bool {\n    reconcile_wal_checkpoint(1, 3)\n}\n",
    );
    f.write(
        "crates/gateway/src/api.rs",
        "use crate::rpc::handler::handle_rpc;\n\npub fn dispatch_api(epoch: u64) -> bool {\n    handle_rpc(epoch)\n}\n",
    );
    f.write(
        "crates/wal/tests/wal_smoke.rs",
        "#[test]\nfn smoke_wal_checkpoint() {\n    assert!(reconcile_wal_checkpoint(2, 5));\n}\n",
    );
    f.write(
        "crates/gateway/tests/api_test.rs",
        "#[test]\nfn smoke_gateway_api() {\n    assert!(handle_rpc(7));\n}\n",
    );
    for i in 0..5 {
        f.write(
            &format!("crates/fillers/src/u_{i}.rs"),
            "// comment about reconcile_wal_checkpoint\nuse crate::wal::reconcile::reconcile_wal_checkpoint;\n",
        );
    }
    f.write(
        "crates/fillers/src/u_multiline.rs",
        "use crate::wal::reconcile::{\n    OtherType,\n    reconcile_wal_checkpoint,\n};\n",
    );
}

#[test]
fn depth1_bidirectional_def_in_test_out_and_import_exclusion() {
    let f = Fixture::new("depth1");
    seed_chain_repo(&f);
    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");

    let out_toon = hyp_cmd(
        &sock,
        true,
        &[],
        &["blast", "reconcile_wal_checkpoint", &root],
    );
    assert_eq!(out_toon.status.code(), Some(0), "{out_toon:?}");
    let toon = stdout_str(&out_toon);
    assert!(
        toon.len() <= 2_400,
        "depth-1 TOON exceeded 600-token (2400B) cap: {} bytes\n{toon}",
        toon.len()
    );
    assert!(
        toon.starts_with("# blast sym=reconcile_wal_checkpoint depth=1 resolution=unique "),
        "{toon}"
    );
    assert!(toon.contains("# DEF resolution=unique count=1\n"), "{toon}");
    assert!(toon.contains("# IN resolution=unique count=2\n"), "{toon}");
    assert!(
        toon.contains("# TEST resolution=unique count=2\n"),
        "{toon}"
    );
    assert!(toon.contains("# OUT resolution=unique count=1\n"), "{toon}");
    assert!(toon.contains("validate_epoch_quorum"), "{toon}");
    assert!(
        !toon.contains("verify_quorum_hash"),
        "depth=1 must stay 1-hop: {toon}"
    );
    assert!(
        !toon.contains("u_0.rs"),
        "imports should be excluded: {toon}"
    );
    assert!(
        !toon.contains("u_multiline.rs"),
        "multiline imports excluded: {toon}"
    );
    assert!(toon.ends_with("# end\n"), "{toon}");

    let out_json = hyp_cmd(
        &sock,
        true,
        &[("HYP_AGENT_FORMAT", "json")],
        &["blast", "reconcile_wal_checkpoint", &root],
    );
    assert_eq!(out_json.status.code(), Some(0), "{out_json:?}");
    let v = json_reply(&out_json);
    assert_eq!(v["resolution"], "unique", "{v}");
    assert_eq!(v["def"]["count"], 1, "{v}");
    assert_eq!(v["in"]["count"], 2, "{v}");
    assert_eq!(v["test"]["count"], 2, "{v}");
    assert_eq!(v["out"]["count"], 1, "{v}");
    assert_eq!(v["imports_omitted"], 6, "{v}");
    assert_eq!(
        v["out"]["items"][0]["symbol"], "validate_epoch_quorum",
        "{v}"
    );
    assert_eq!(v["out"]["items"][0]["hop"], 1, "{v}");
}

#[test]
fn depth2_expands_two_hop_callees_and_callers_within_budget() {
    let f = Fixture::new("depth2");
    seed_chain_repo(&f);
    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");

    let out_toon = hyp_cmd(
        &sock,
        true,
        &[],
        &["blast", "reconcile_wal_checkpoint", &root, "--depth", "2"],
    );
    assert_eq!(out_toon.status.code(), Some(0), "{out_toon:?}");
    let toon = stdout_str(&out_toon);
    assert!(
        toon.len() <= 4_800,
        "depth-2 TOON exceeded 1200-token (4800B) cap: {} bytes\n{toon}",
        toon.len()
    );
    assert!(toon.contains("depth=2 "), "{toon}");
    assert!(toon.contains("validate_epoch_quorum"), "{toon}");
    assert!(toon.contains("verify_quorum_hash"), "{toon}");
    assert!(toon.contains("hop=2,via=validate_epoch_quorum"), "{toon}");
    assert!(
        toon.contains("dispatch_api"),
        "2-hop IN caller expected: {toon}"
    );
    assert!(
        toon.contains("api_test.rs"),
        "2-hop TEST caller expected: {toon}"
    );

    let out_json = hyp_cmd(
        &sock,
        true,
        &[("HYP_AGENT_FORMAT", "json")],
        &["blast", "reconcile_wal_checkpoint", &root, "--depth=2"],
    );
    let v = json_reply(&out_json);
    assert_eq!(v["depth"], 2, "{v}");
    assert_eq!(v["out"]["count"], 2, "{v}");
    assert_eq!(v["in"]["count"], 3, "{v}");
    assert_eq!(v["test"]["count"], 3, "{v}");
}

#[test]
fn collapses_over_12_callers_and_enforces_token_budget() {
    let f = Fixture::new("collapse");
    let mut long_def = String::from("pub fn high_fanout_hub(x: u64) -> u64 {\n");
    for i in 0..16 {
        long_def.push_str(&format!("    let step_{i} = x + {i};\n"));
    }
    long_def.push_str("    step_0 + step_15\n}\n");
    f.write("crates/core/src/hub.rs", &long_def);

    for i in 0..12 {
        f.write(
            &format!("crates/rpc/src/r_{i:02}.rs"),
            &format!("pub fn rpc_{i}(v: u64) -> u64 {{ high_fanout_hub(v) }}\n"),
        );
    }
    for i in 0..5 {
        f.write(
            &format!("crates/worker/src/w_{i:02}.rs"),
            &format!("pub fn work_{i}(v: u64) -> u64 {{ high_fanout_hub(v) }}\n"),
        );
    }
    for i in 0..3 {
        f.write(
            &format!("crates/cli/src/c_{i:02}.rs"),
            &format!("pub fn cli_{i}(v: u64) -> u64 {{ high_fanout_hub(v) }}\n"),
        );
    }

    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");
    let out_toon = hyp_cmd(&sock, true, &[], &["blast", "high_fanout_hub", &root]);
    assert_eq!(out_toon.status.code(), Some(0), "{out_toon:?}");
    let toon = stdout_str(&out_toon);
    assert!(toon.len() <= 2_400, "bytes={}:\n{toon}", toon.len());
    assert!(toon.contains("collapsed_from=20"), "{toon}");
    assert!(toon.contains("# dir crates/rpc/src 12"), "{toon}");
    assert!(toon.contains("# dir crates/worker/src 5"), "{toon}");
    assert!(toon.contains("# dir crates/cli/src 3"), "{toon}");

    let v = json_reply(&hyp_cmd(
        &sock,
        true,
        &[("HYP_AGENT_FORMAT", "json")],
        &["blast", "high_fanout_hub", &root],
    ));
    assert_eq!(v["in"]["count"], 20, "{v}");
    assert_eq!(v["in"]["collapsed"], true, "{v}");
    assert_eq!(v["in"]["items"].as_array().unwrap().len(), 3, "{v}");
}

#[test]
fn disambiguates_ambiguous_vs_scoped_and_protects_secrets() {
    let f = Fixture::new("disambig");
    f.write(
        "src/wallet.rs",
        "pub struct Wallet;\nimpl Wallet {\n    pub fn new() -> Self { Self }\n}\n",
    );
    f.write(
        "src/order.rs",
        "pub struct Order;\nimpl Order {\n    pub fn new() -> Self { Self }\n}\n",
    );
    f.write(
        "src/user.rs",
        "pub struct User;\nimpl User {\n    pub fn new() -> Self { Self }\n}\n",
    );
    f.write(
        "src/app.rs",
        "pub fn make_wallet() -> Wallet { Wallet::new() }\npub fn make_order() -> Order { Order::new() }\n",
    );
    f.write(
        "src/sec_caller.rs",
        "pub fn call_secret_helper() -> bool { secret_token_gate() }\n",
    );
    f.write(
        ".env.secret",
        "API_KEY=NEVER_LEAK_XYZ\npub fn secret_token_gate() -> bool { true }\n",
    );

    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");

    let v_ambig = json_reply(&hyp_cmd(
        &sock,
        true,
        &[("HYP_AGENT_FORMAT", "json")],
        &["blast", "new", &root],
    ));
    assert_eq!(v_ambig["resolution"], "ambiguous(3)", "{v_ambig}");
    assert_eq!(v_ambig["def"]["resolution"], "ambiguous(3)", "{v_ambig}");
    assert_eq!(v_ambig["in"]["resolution"], "ambiguous(3)", "{v_ambig}");
    assert_eq!(v_ambig["def"]["count"], 3, "{v_ambig}");

    let v_scoped = json_reply(&hyp_cmd(
        &sock,
        true,
        &[("HYP_AGENT_FORMAT", "json")],
        &["blast", "Wallet::new", &root],
    ));
    assert_eq!(v_scoped["resolution"], "scoped", "{v_scoped}");
    assert_eq!(v_scoped["def"]["count"], 1, "{v_scoped}");
    assert_eq!(
        v_scoped["def"]["items"][0]["path"], "src/wallet.rs",
        "{v_scoped}"
    );
    assert_eq!(v_scoped["in"]["count"], 1, "{v_scoped}");
    assert_eq!(
        v_scoped["in"]["items"][0]["enclosing"], "make_wallet",
        "{v_scoped}"
    );

    let out_missing = hyp_cmd(&sock, true, &[], &["blast", "no_such_sym_xyz", &root]);
    assert_eq!(out_missing.status.code(), Some(1));
    assert!(stdout_str(&out_missing).contains("resolution=missing"));

    let out_sec = hyp_cmd(
        &sock,
        true,
        &[],
        &["blast", "-.", "call_secret_helper", &root],
    );
    let s_sec = stdout_str(&out_sec);
    assert!(!s_sec.contains("NEVER_LEAK_XYZ"), "{s_sec}");
    assert!(!s_sec.contains("secret_token_gate() -> bool"), "{s_sec}");
}

#[test]
fn compound_plus_and_live_helper_single_socket_integration() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }

    let f = Fixture::new("helper-live");
    seed_chain_repo(&f);
    for i in 0..320 {
        f.write(
            &format!("crates/noise/src/n_{i:03}.rs"),
            "pub fn neutral_helper() -> u64 { 1 }\n",
        );
    }

    let state = Fixture::new("helper-state");
    let sock_dir = state.0.join("sock");
    let child = Command::new(&helper)
        .arg("serve")
        .arg("--root")
        .arg(&f.0)
        .arg("--sock-dir")
        .arg(&sock_dir)
        .arg("--cache-dir")
        .arg(state.0.join("cache"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _running = Running(child);
    let sock = sock_dir.join("hyperdrive.sock");
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(info) = request(&sock, r#"{"id":1,"op":"info"}"#)
            && info["ok"] == true
            && info["coverage"] == "complete"
        {
            break;
        }
        assert!(Instant::now() < until, "helper did not become ready");
        std::thread::sleep(Duration::from_millis(25));
    }

    let root = f.path("");
    let on = hyp_cmd(&sock, false, &[], &["root", "content", "on", &root]);
    assert_eq!(on.status.code(), Some(0), "{on:?}");
    let _ = hyp_cmd(&sock, true, &[], &["g", "neutral_helper", &root]);

    let t0 = Instant::now();
    let out_d1 = hyp_cmd(
        &sock,
        true,
        &[("HYP_AGENT_FORMAT", "json")],
        &["blast", "reconcile_wal_checkpoint", &root],
    );
    let d1_wall_us = t0.elapsed().as_micros();
    assert_eq!(out_d1.status.code(), Some(0), "{out_d1:?}");
    let v1 = json_reply(&out_d1);
    assert_eq!(v1["def"]["count"], 1, "{v1}");
    assert_eq!(v1["in"]["count"], 2, "{v1}");
    assert_eq!(v1["test"]["count"], 2, "{v1}");
    assert_eq!(v1["out"]["count"], 1, "{v1}");

    let t1 = Instant::now();
    let out_combo = hyp_cmd(
        &sock,
        true,
        &[],
        &[
            "g",
            "-c",
            "reconcile_wal_checkpoint",
            &root,
            "+",
            "blast",
            "reconcile_wal_checkpoint",
            &root,
            "--depth",
            "2",
        ],
    );
    let combo_wall_us = t1.elapsed().as_micros();
    assert_eq!(out_combo.status.code(), Some(0), "{out_combo:?}");
    let combo_text = stdout_str(&out_combo);
    assert!(
        combo_text.contains("# blast sym=reconcile_wal_checkpoint depth=2 "),
        "{combo_text}"
    );
    assert!(combo_text.contains("verify_quorum_hash"), "{combo_text}");
    assert!(combo_text.contains("dispatch_api"), "{combo_text}");

    eprintln!(
        "live helper blast latencies: depth1_us={} (wall={}us) compound_depth2_wall={}us",
        v1["us"], d1_wall_us, combo_wall_us
    );
}

#[test]
fn inline_block_comments_and_trait_method_dispatch_bridge_work_end_to_end() {
    let f = Fixture::new("trait-bridge");
    f.write(
        "crates/consensus/src/verifier.rs",
        "pub trait QuorumSignatureVerifier {\n\
             fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool;\n\
             fn shared_ambiguous(&self) -> bool;\n\
         }\n\
         \n\
         pub struct Ed25519Quorum;\n\
         \n\
         impl QuorumSignatureVerifier for Ed25519Quorum {\n\
             fn verify_quorum_sig(&self, _digest: &[u8; 32], epoch: u64) -> bool {\n\
                 epoch > 0\n\
             }\n\
             fn shared_ambiguous(&self) -> bool { true }\n\
         }\n\
         \n\
         pub trait OtherService {\n\
             fn shared_ambiguous(&self) -> bool;\n\
         }\n",
    );
    f.write(
        "crates/consensus/src/quorum_guard.rs",
        "use crate::verifier::QuorumSignatureVerifier;\n\
         \n\
         pub fn validate_proposal(v: &dyn QuorumSignatureVerifier, digest: &[u8; 32], epoch: u64) -> bool {\n\
             /* decoy verify_quantum_checkpoint(&root); */\n\
             let _ckpt_ok = /* audit */ verify_quantum_checkpoint(digest) && v.verify_quorum_sig(digest, epoch);\n\
             _ckpt_ok\n\
         }\n\
         \n\
         pub fn verify_quantum_checkpoint(digest: &[u8; 32]) -> bool {\n\
             !digest.is_empty()\n\
         }\n",
    );
    f.write(
        "crates/consensus/tests/quorum_test.rs",
        "use crate::verifier::QuorumSignatureVerifier;\n\
         \n\
         #[test]\n\
         fn checks_quorum_sig(v: &dyn QuorumSignatureVerifier) {\n\
             assert!(v.verify_quorum_sig(&[1; 32], 7));\n\
         }\n",
    );
    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");

    // 1. Mid-line `/* audit */ verify_quantum_checkpoint(...)` must count as IN=1 (not dropped).
    let out_ckpt = hyp_cmd(
        &sock,
        true,
        &[],
        &["blast", "verify_quantum_checkpoint", &root],
    );
    assert_eq!(out_ckpt.status.code(), Some(0), "{out_ckpt:?}");
    let ckpt_toon = stdout_str(&out_ckpt);
    assert!(
        ckpt_toon.contains("# IN resolution=unique count=1\n"),
        "expected inline block-comment trailing caller preserved: {ckpt_toon}"
    );
    assert!(ckpt_toon.contains("validate_proposal"), "{ckpt_toon}");

    // 2. Trait blast emits `# method_calls` with unique `verify_quorum_sig` IN+TEST callers,
    //    and reports `shared_ambiguous` as `ambiguous(2)` WITHOUT merging callers.
    let out_trait = hyp_cmd(
        &sock,
        true,
        &[],
        &["blast", "QuorumSignatureVerifier", &root],
    );
    assert_eq!(out_trait.status.code(), Some(0), "{out_trait:?}");
    let trait_toon = stdout_str(&out_trait);
    let trait_head = trait_toon.lines().next().unwrap_or("");
    assert!(
        trait_head.contains("in=2") && trait_head.contains("test=2"),
        "line 1 must conserve direct+method caller counts (no test=0 contradiction): {trait_head}"
    );
    assert!(
        trait_toon.contains("# method_calls via=QuorumSignatureVerifier"),
        "{trait_toon}"
    );
    assert!(
        trait_toon.contains(
            "# method verify_quorum_sig via=QuorumSignatureVerifier resolution=unique impls=1 in=1 test=1"
        ),
        "{trait_toon}"
    );
    assert!(
        trait_toon.contains("validate_proposal") && trait_toon.contains("quorum_test.rs"),
        "{trait_toon}"
    );
    assert!(
        trait_toon.contains(
            "# method shared_ambiguous via=QuorumSignatureVerifier resolution=ambiguous(2) impls=1 in=0 test=0"
        ),
        "{trait_toon}"
    );

    // 3. Direct method blast on same-trait method (`verify_quorum_sig`) resolves as `polymorphic`
    //    (never `ambiguous(2)`), whereas unrelated free-fn collision (`shared_ambiguous`) stays `ambiguous(2)`.
    let out_poly = hyp_cmd(&sock, true, &[], &["blast", "verify_quorum_sig", &root]);
    assert_eq!(out_poly.status.code(), Some(0), "{out_poly:?}");
    let poly_toon = stdout_str(&out_poly);
    assert!(
        poly_toon.contains("resolution=polymorphic"),
        "expected same-trait method blast to resolve as polymorphic: {poly_toon}"
    );
    let out_amb = hyp_cmd(&sock, true, &[], &["blast", "shared_ambiguous", &root]);
    assert_eq!(out_amb.status.code(), Some(0), "{out_amb:?}");
    let amb_toon = stdout_str(&out_amb);
    assert!(
        amb_toon.contains("resolution=ambiguous(3)")
            || amb_toon.contains("resolution=ambiguous(2)"),
        "expected unrelated free fn collision to stay ambiguous: {amb_toon}"
    );

    let out_json = hyp_cmd(
        &sock,
        true,
        &[("HYP_AGENT_FORMAT", "json")],
        &["blast", "QuorumSignatureVerifier", &root],
    );
    assert_eq!(out_json.status.code(), Some(0), "{out_json:?}");
    let vj = json_reply(&out_json);
    let mc = vj["method_calls"].as_array().expect("method_calls JSON");
    assert_eq!(mc.len(), 2, "{vj}");
    assert_eq!(mc[0]["method"], "verify_quorum_sig");
    assert_eq!(mc[0]["resolution"], "unique");
    assert_eq!(mc[0]["in"]["count"], 1);
    assert_eq!(mc[0]["test"]["count"], 1);
    assert_eq!(mc[1]["method"], "shared_ambiguous");
    assert_eq!(mc[1]["resolution"], "ambiguous(2)");
    assert_eq!(mc[1]["in"]["count"], 0);
}
