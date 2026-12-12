//! Integration checks for `EXP-W18-4` semantic bucketing, import decoy folding,
//! starvation rescue (`T2`/`T8`), and 1-hop callee definition fusion (`T5`), across both
//! Tier 0 fallback and live `hyperdrive-helper` with `.hdtri`.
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
            "hd-symfusion-{tag}-{}-{}",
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
        .env_remove("HYP_NO_XREF")
        .env("HYP_AGENT_FORMAT", "json")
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

fn json_reply(out: &Output) -> Value {
    let s = String::from_utf8_lossy(&out.stdout);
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

fn seed_t2(f: &Fixture) {
    for i in 0..220 {
        f.write(
            &format!("crates/a_fillers/src/f_{i:03}.rs"),
            "// See ShardLeaseCoordinator for lease details\nuse crate::z_lease::ShardLeaseCoordinator;\npub fn noop() {}\n",
        );
    }
    f.write(
        "crates/z_lease/src/coordinator.rs",
        "//! Distributed shard lease state.\n\npub struct ShardLeaseCoordinator {\n    pub epoch_id: u64,\n    pub owner_node: String,\n    pub lease_ttl_ms: u64,\n    pub fencing_token: u128,\n}\n",
    );
}

fn seed_t5(f: &Fixture) {
    f.write(
        "crates/wal/src/reconcile.rs",
        "use crate::merkle::quorum_gate::validate_epoch_quorum;\n\npub fn reconcile_wal_checkpoint(epoch: u64, digest: u64) -> bool {\n    let buf = Vec::with_capacity(8);\n    println!(\"reconcile {}\", digest);\n    if buf.is_empty() && validate_epoch_quorum(epoch) {\n        return true;\n    }\n    false\n}\n",
    );
    f.write(
        "crates/merkle/src/quorum_gate.rs",
        "//! Epoch quorum validator.\n\npub fn validate_epoch_quorum(epoch: u64) -> bool {\n    let tag = 0x9e3779b9u64;\n    epoch > 0 && tag != 0\n}\n",
    );
    for i in 1..=3 {
        f.write(
            &format!("crates/rpc/src/caller_{i}.rs"),
            "use crate::wal::reconcile::reconcile_wal_checkpoint;\n\npub fn handle(epoch: u64) -> bool {\n    reconcile_wal_checkpoint(epoch, 7)\n}\n",
        );
    }
}

#[test]
fn t2_import_decoy_folding_and_starvation_rescue_tier0() {
    let f = Fixture::new("t2-tier0");
    seed_t2(&f);
    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");

    let out = hyp_cmd(&sock, true, &[], &["g", "ShardLeaseCoordinator", &root]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v = json_reply(&out);

    assert_eq!(v["imports_omitted"], 219, "{v}");
    assert_eq!(v["m"], 441, "{v}");
    assert_eq!(v["total_matching_files"], 221, "{v}");
    assert!(v.get("trunc").is_none(), "expected complete view: {v}");
    assert!(v.get("next_offset").is_none(), "{v}");

    let files = v["f"].as_array().unwrap();
    assert_eq!(files.len(), 2, "{v}");
    assert_eq!(files[0][0], "z_lease/src/coordinator.rs", "{v}");
    let def_rows = files[0][2].as_array().unwrap();
    assert!(
        def_rows
            .iter()
            .any(|r| r.as_str().unwrap().contains("owner_node"))
            && def_rows
                .iter()
                .any(|r| r.as_str().unwrap().contains("lease_ttl_ms")),
        "expected X-Ray struct body expansion despite >5 total matches: {def_rows:?}"
    );
}

#[test]
fn t8_alternation_import_folding_preserves_trait_and_struct_defs() {
    let f = Fixture::new("t8-tier0");
    for i in 0..200 {
        let line = if i % 2 == 0 {
            "// Snapshot decoy\nuse crate::z_raft::StateMachineSnapshot;\n"
        } else {
            "// Compactor decoy\nuse crate::z_raft::RaftLogCompactor;\n"
        };
        f.write(&format!("crates/a_fillers/src/d_{i:03}.rs"), line);
    }
    f.write(
        "crates/z_raft/src/snapshot.rs",
        "pub trait StateMachineSnapshot {\n    fn capture(&self) -> u64;\n}\n",
    );
    f.write(
        "crates/z_raft/src/compactor.rs",
        "pub struct RaftLogCompactor {\n    pub retain_epochs: u32,\n    pub byte_limit: u64,\n}\n",
    );

    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");
    let out = hyp_cmd(
        &sock,
        true,
        &[],
        &["g", "StateMachineSnapshot|RaftLogCompactor", &root],
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v = json_reply(&out);

    assert_eq!(v["imports_omitted"], 199, "{v}");
    assert_eq!(v["m"], 202, "{v}");
    assert_eq!(v["total_matching_files"], 202, "{v}");
    assert!(v.get("trunc").is_none(), "{v}");

    let files = v["f"].as_array().unwrap();
    assert_eq!(files.len(), 3, "{v}");
    let joined = serde_json::to_string(&files[..2]).unwrap();
    assert!(joined.contains("capture"), "{joined}");
    assert!(joined.contains("retain_epochs"), "{joined}");
}

#[test]
fn t5_two_hop_callee_fusion_in_turn_one_and_caller_preservation() {
    let f = Fixture::new("t5-tier0");
    seed_t5(&f);
    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");

    let out = hyp_cmd(&sock, true, &[], &["g", "reconcile_wal_checkpoint", &root]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v = json_reply(&out);

    assert_eq!(v["xref"], "name-resolved", "{v}");
    assert_eq!(v["f"][0][0], "wal/src/reconcile.rs", "{v}");
    assert_eq!(v["f"].as_array().unwrap().len(), 4, "{v}");

    let callees = v["callees"].as_array().expect("callees");
    assert_eq!(callees.len(), 1, "{callees:?}");
    assert_eq!(callees[0][0], "merkle/src/quorum_gate.rs", "{v}");
    assert_eq!(callees[0][1], 3, "{v}");
    assert!(
        callees[0][2]
            .as_str()
            .unwrap()
            .contains("pub fn validate_epoch_quorum(epoch: u64) -> bool"),
        "{callees:?}"
    );
}

#[test]
fn opt_out_guards_and_callee_noise_limits() {
    let f = Fixture::new("guards");
    seed_t2(&f);
    seed_t5(&f);
    f.write(
        "crates/noisy/src/fanout.rs",
        "pub fn busy_dispatch() {\n    h1();\n    h2();\n    h3();\n    h4();\n}\n",
    );
    f.write(
        "crates/noisy/src/long_fn.rs",
        &format!(
            "pub fn long_dispatch() {{\n{}\n}}\n",
            (0..13)
                .map(|_| "    validate_epoch_quorum(1);")
                .collect::<Vec<_>>()
                .join("\n")
        ),
    );
    f.write(
        "crates/noisy/src/helpers.rs",
        "pub fn h1() {}\npub fn h2() {}\npub fn h3() {}\npub fn h4() {}\n",
    );
    f.write(
        "crates/secret_caller/src/sec.rs",
        "pub fn call_secret() -> bool { secret_token_gate() }\n",
    );
    f.write(
        ".env.secret",
        "pub fn secret_token_gate() -> bool { true }\n",
    );

    let sock = f.0.join("missing/hyperdrive.sock");
    let root = f.path("");

    let env_off = hyp_cmd(
        &sock,
        true,
        &[("HYP_NO_XREF", "1")],
        &["g", "ShardLeaseCoordinator", &root],
    );
    let v_env = json_reply(&env_off);
    assert!(v_env.get("imports_omitted").is_none(), "{v_env}");
    assert!(v_env.get("xref").is_none(), "{v_env}");

    let flag_off = hyp_cmd(
        &sock,
        true,
        &[],
        &["g", "--no-xref", "reconcile_wal_checkpoint", &root],
    );
    let v_flag = json_reply(&flag_off);
    assert!(v_flag.get("callees").is_none(), "{v_flag}");
    assert!(v_flag.get("xref").is_none(), "{v_flag}");

    // >3 distinct callees: suppressed cleanly
    let v_fanout = json_reply(&hyp_cmd(&sock, true, &[], &["g", "busy_dispatch", &root]));
    assert!(v_fanout.get("callees").is_none(), "{v_fanout}");

    // >12 line DEF body: suppressed cleanly
    let v_long = json_reply(&hyp_cmd(&sock, true, &[], &["g", "long_dispatch", &root]));
    assert!(v_long.get("callees").is_none(), "{v_long}");

    // Secret files never leak into callees even when `-.` is passed.
    let sec_out = hyp_cmd(&sock, true, &[], &["g", "-.", "call_secret", &root]);
    let v_sec = json_reply(&sec_out);
    assert!(v_sec.get("callees").is_none(), "{v_sec}");
    let raw_sec = String::from_utf8_lossy(&sec_out.stdout);
    assert!(
        !raw_sec.contains("secret_token_gate() -> bool"),
        "{raw_sec}"
    );
}

#[test]
fn live_helper_hdtri_end_to_end_sym_fusion_and_latency() {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }

    let f = Fixture::new("helper-live");
    seed_t2(&f);
    seed_t5(&f);
    for i in 0..350 {
        f.write(
            &format!("crates/z_noise/src/n_{i:03}.rs"),
            "pub fn unrelated_helper() -> u64 { 1 }\n",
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

    // Warm content index before timing T2 / T5.
    let _ = hyp_cmd(&sock, true, &[], &["g", "unrelated_helper", &root]);

    let t2_start = Instant::now();
    let out_t2 = hyp_cmd(&sock, true, &[], &["g", "ShardLeaseCoordinator", &root]);
    let t2_wall = t2_start.elapsed().as_micros();
    assert_eq!(out_t2.status.code(), Some(0), "{out_t2:?}");
    let vt2 = json_reply(&out_t2);
    assert!(vt2.get("tier0").is_none(), "expected helper: {vt2}");
    assert_eq!(vt2["imports_omitted"], 219, "{vt2}");
    assert_eq!(vt2["f"][0][0], "z_lease/src/coordinator.rs", "{vt2}");
    assert!(vt2.get("trunc").is_none(), "{vt2}");
    assert!(
        serde_json::to_string(&vt2["f"][0][2])
            .unwrap()
            .contains("owner_node"),
        "{vt2}"
    );

    let t5_start = Instant::now();
    let out_t5 = hyp_cmd(&sock, true, &[], &["g", "reconcile_wal_checkpoint", &root]);
    let t5_wall = t5_start.elapsed().as_micros();
    assert_eq!(out_t5.status.code(), Some(0), "{out_t5:?}");
    let vt5 = json_reply(&out_t5);
    assert!(vt5.get("tier0").is_none(), "expected helper: {vt5}");
    assert_eq!(vt5["xref"], "name-resolved", "{vt5}");
    assert_eq!(vt5["callees"][0][0], "merkle/src/quorum_gate.rs", "{vt5}");
    assert_eq!(vt5["callees"][0][1], 3, "{vt5}");

    let t5_noxref = hyp_cmd(
        &sock,
        true,
        &[("HYP_NO_XREF", "1")],
        &["g", "reconcile_wal_checkpoint", &root],
    );
    let vt5_off = json_reply(&t5_noxref);
    assert!(vt5_off.get("xref").is_none(), "{vt5_off}");

    eprintln!(
        "live helper sym_fusion latencies: t2_us={} (wall={}us) t5_us={} (wall={}us) t5_noxref_us={}",
        vt2["us"], t2_wall, vt5["us"], t5_wall, vt5_off["us"]
    );
}
