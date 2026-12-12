//! End-to-end tests for Wave-22 `EXP-W22-1B`:
//! 1. Collapsed `-c` replies attach an exact top-3 `exts=` histogram (`files > 5`) without dumping
//!    per-file lists, conserving `total_matching_files` (`+other` on >3 extensions) and keeping
//!    single-scope `# base=` pinned to the searched directory.
//! 2. `sym_fusion` suppresses trailing decoy-only `# hm .../mod_000` heatmap lines when `1..=2`
//!    unique `[def]` blocks are X-Ray expanded and `imports_omitted >= 20`, while preserving `# hm`
//!    whenever a bucket matches a real `[def]` or signal directory.

use hd::toon_sigil::parse_toon_grep;
use serde_json::Value;
#[cfg(unix)]
use serde_json::json;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Stdio;
use std::process::{Command, Output};
#[cfg(unix)]
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
#[cfg(unix)]
use std::thread;
#[cfg(unix)]
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("hd-w22-1b-{tag}-{}-{ns}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let canon = std::fs::canonicalize(&dir).unwrap_or(dir);
        Self(canon)
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.0.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    fn path(&self, rel: &str) -> String {
        if rel.is_empty() {
            self.0.to_string_lossy().into_owned()
        } else {
            self.0.join(rel).to_string_lossy().into_owned()
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hyp_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hyp")
}

fn run_hyp(sock: &Path, toon: bool, args: &[&str]) -> Output {
    let mut cmd = Command::new(hyp_bin());
    cmd.args(args)
        .env("HYPERDRIVE_SOCK", sock)
        .env("CLAUDECODE", "1")
        .env("HYP_AGENT_FORMAT", if toon { "toon" } else { "json" })
        .env_remove("HYP_NO_COMPOUND")
        .env_remove("HYP_NO_XREF")
        .env_remove("HYP_NO_CERT")
        .env_remove("HYP_SESSION_DEDUP");
    cmd.output().expect("spawn hyp")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn count_collapse_emits_exact_exts_histogram_for_single_and_multi_scope() {
    let f = Fixture::new("exts");
    for i in 0..17 {
        f.write(
            &format!("crates/storage/src/mod_000/u_{i:02}.rs"),
            "pub fn raw_read() { unsafe { core::ptr::read(0 as *const u8) }; }\n",
        );
    }
    for i in 0..12 {
        f.write(
            &format!("services/ledger/src/mod_000/u_{i:02}.rs"),
            "pub fn seal_raw() { unsafe { core::ptr::read(0 as *const u8) }; }\n",
        );
    }
    for i in 0..5 {
        f.write(
            &format!("crates/transport/src/mod_000/u_{i:02}.rs"),
            "pub fn wire_raw() { unsafe { core::ptr::read(0 as *const u8) }; }\n",
        );
    }
    for i in 0..6 {
        f.write(&format!("services/mixed/m_{i}.rs"), "unsafe { 1 }\n");
    }
    for i in 0..2 {
        f.write(&format!("services/mixed/m_{i}.ts"), "// unsafe { 1 }\n");
    }
    f.write("services/mixed/m_0.py", "# unsafe { 1 }\n");
    f.write("services/mixed/m_0.toml", "note = \"unsafe { 1 }\"\n");

    let sock = f.0.join("missing/hyperdrive.sock");
    let storage = f.path("crates/storage");
    let ledger = f.path("services/ledger");
    let transport = f.path("crates/transport");
    let mixed = f.path("services/mixed");

    // 1. Single-scope T11 (`17` `.rs` files): TOON pins `# base=<storage>` and emits `exts=rs:17`.
    let out_s = run_hyp(&sock, true, &["g", "-c", r"unsafe \{", &storage]);
    assert_eq!(out_s.status.code(), Some(0), "{}", stderr_str(&out_s));
    let toon_s = stdout_str(&out_s);
    assert!(
        toon_s.contains(&format!("# base={storage} ")) && !toon_s.contains("mod_000"),
        "expected scope-pinned base without mod_000: {toon_s}"
    );
    assert!(
        toon_s.contains("m=17 files=17 exact exts=rs:17"),
        "expected exact exts=rs:17 header: {toon_s}"
    );
    assert!(!toon_s.contains("f_omitted"), "{toon_s}");
    let parsed_s = parse_toon_grep(&toon_s).expect("parse TOON");
    assert_eq!(parsed_s["m"], 17);
    assert_eq!(parsed_s["total_matching_files"], 17);
    assert_eq!(parsed_s["exts"], "rs:17");

    // JSON mode preserves `f_omitted: true` alongside `exts: "rs:17"`.
    let out_j = run_hyp(&sock, false, &["g", "-c", r"unsafe \{", &storage]);
    assert_eq!(out_j.status.code(), Some(0), "{}", stderr_str(&out_j));
    let vj: Value = serde_json::from_str(stdout_str(&out_j).trim()).unwrap();
    assert_eq!(vj["f_omitted"], true);
    assert_eq!(vj["exts"], "rs:17");
    assert!(vj.get("f").is_none());

    // 2. Multi-scope T11 (`17`, `12`, `5`): `> 5` scopes get `exts=`, `5`-file scope omits `exts=`.
    let out_m = run_hyp(
        &sock,
        true,
        &["g", "-c", r"unsafe \{", &storage, &ledger, &transport],
    );
    assert_eq!(out_m.status.code(), Some(0), "{}", stderr_str(&out_m));
    let toon_m = stdout_str(&out_m);
    assert!(toon_m.contains("m=17 files=17 "), "{toon_m}");
    assert!(toon_m.contains("exts=rs:17"), "{toon_m}");
    assert!(toon_m.contains("exts=rs:12"), "{toon_m}");
    assert!(!toon_m.contains("exts=rs:5"), "{toon_m}");
    assert!(toon_m.ends_with("# sum m=34 files=34\n"), "{toon_m}");

    // 3. Mixed 4-extension scope (`10` files): top 3 + `other:1` sums exactly to `10`.
    let out_mix = run_hyp(&sock, true, &["g", "-c", r"unsafe \{", &mixed]);
    assert_eq!(out_mix.status.code(), Some(0), "{}", stderr_str(&out_mix));
    let toon_mix = stdout_str(&out_mix);
    assert!(
        toon_mix.contains("m=10 files=10 exact exts=rs:6,ts:2,py:1,other:1"),
        "{toon_mix}"
    );

    // 4. Single-scope `<= 8` files (`transport` = 5 files): NOT collapsed, shows per-file list.
    let out_t = run_hyp(&sock, true, &["g", "-c", r"unsafe \{", &transport]);
    assert_eq!(out_t.status.code(), Some(0), "{}", stderr_str(&out_t));
    let toon_t = stdout_str(&out_t);
    assert!(toon_t.contains("u_00.rs (1)"), "{toon_t}");
    assert!(!toon_t.contains("exts="), "{toon_t}");
}

#[cfg(unix)]
fn spawn_mock_hm_helper(
    sock: &Path,
    root: &Path,
    hm: Value,
) -> (Arc<AtomicUsize>, thread::JoinHandle<()>) {
    let listener = UnixListener::bind(sock).expect("bind mock unix sock");
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicUsize::new(0));
    let stop_t = Arc::clone(&stop);
    let root_s = root.to_string_lossy().into_owned();
    let handle = thread::spawn(move || {
        let mut tuples = Vec::new();
        tuples.push(json!([
            "crates/storage/src/lease_coordinator.rs",
            1,
            ["3:pub struct ShardLeaseCoordinator {"]
        ]));
        for i in 0..30 {
            tuples.push(json!([
                format!("crates/merkle/src/mod_000/u_{i:03}.rs"),
                1,
                ["1:use crate::storage::ShardLeaseCoordinator;"]
            ]));
        }
        for i in 0..10 {
            tuples.push(json!([
                format!("crates/transport/src/mod_000/unit_{i:03}.py"),
                1,
                ["1:// See crate::storage::ShardLeaseCoordinator for lease invariants."]
            ]));
        }
        while stop_t.load(Ordering::Relaxed) == 0 {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut writer = stream;
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        let req: Value = serde_json::from_str(line.trim()).unwrap();
                        let id = req["id"].as_u64().unwrap_or(1);
                        let reply = match req["op"].as_str().unwrap_or("") {
                            "hello" => json!({
                                "id": id,
                                "ok": true,
                                "protocol": 2,
                                "version": "test",
                                "grep": true,
                                "backend": "mock",
                                "roots": [root_s]
                            }),
                            "grep" => json!({
                                "id": id,
                                "ok": true,
                                "b": root_s,
                                "m": 221,
                                "total_matching_files": 221,
                                "trunc": true,
                                "f": tuples,
                                "hm": hm,
                                "us": 90,
                                "scanned": 49917,
                                "total_indexed": 49917,
                                "scan_complete": true
                            }),
                            other => panic!("unexpected mock op: {other}"),
                        };
                        writeln!(writer, "{reply}").unwrap();
                        writer.flush().unwrap();
                        line.clear();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (stop, handle)
}

#[cfg(unix)]
#[test]
fn sym_fusion_trims_decoy_only_hm_end_to_end_and_keeps_signal_hm() {
    let f = Fixture::new("hm-e2e");
    f.write(
        "crates/storage/src/lease_coordinator.rs",
        "//! Distributed shard lease.\n\n\
         pub struct ShardLeaseCoordinator {\n\
             pub epoch_id: u64,\n\
             pub quorum_size: usize,\n\
             pub renew_interval_ms: u64,\n\
             pub fencing_token: u128,\n\
         }\n",
    );
    let root = f.path("");

    // 1. All `# hm` buckets are decoy shard dirs (`.../mod_000`): trimmed!
    let sock_decoy = f.0.join("decoy.sock");
    let decoy_hm = json!([
        ["crates/merkle/src/mod_000", 44, 22],
        ["crates/storage/src/mod_000", 44, 22],
        ["crates/telemetry/src/mod_000", 44, 22],
        ["web/dashboard/src/mod_000", 44, 22]
    ]);
    let (stop1, h1) = spawn_mock_hm_helper(&sock_decoy, &f.0, decoy_hm);
    let out1 = run_hyp(&sock_decoy, true, &["g", "ShardLeaseCoordinator", &root]);
    stop1.store(1, Ordering::Relaxed);
    h1.join().unwrap();

    assert_eq!(out1.status.code(), Some(0), "{}", stderr_str(&out1));
    let toon1 = stdout_str(&out1);
    assert!(
        toon1.contains("crates/storage/src/lease_coordinator.rs [def]:"),
        "{toon1}"
    );
    assert!(
        toon1.contains("epoch_id") && toon1.contains("fencing_token"),
        "expected X-Ray struct expansion: {toon1}"
    );
    assert!(toon1.contains("imports_omitted="), "{toon1}");
    assert!(
        !toon1.contains("\n# hm "),
        "decoy-only # hm rows must be suppressed:\n{toon1}"
    );
    let parsed1 = parse_toon_grep(&toon1).expect("parse TOON");
    assert!(parsed1["imports_omitted"].as_u64().unwrap_or(0) >= 20);
    assert!(parsed1.get("hm").is_none(), "{parsed1}");

    // 2. When any `# hm` row matches the `[def]` parent dir (`crates/storage/src`), preserve `# hm`.
    let sock_sig = f.0.join("sig.sock");
    let sig_hm = json!([
        ["crates/storage/src", 3, 2],
        ["crates/merkle/src/mod_000", 44, 22]
    ]);
    let (stop2, h2) = spawn_mock_hm_helper(&sock_sig, &f.0, sig_hm);
    let out2 = run_hyp(&sock_sig, true, &["g", "ShardLeaseCoordinator", &root]);
    stop2.store(1, Ordering::Relaxed);
    h2.join().unwrap();

    assert_eq!(out2.status.code(), Some(0), "{}", stderr_str(&out2));
    let toon2 = stdout_str(&out2);
    assert!(
        toon2.contains("\n# hm crates/storage/src 3/2\n"),
        "signal dir heatmap must be preserved:\n{toon2}"
    );
    assert!(
        toon1.len() + 60 < toon2.len(),
        "trimmed output ({}) should be materially smaller than heatmap output ({})",
        toon1.len(),
        toon2.len()
    );
}

#[cfg(unix)]
struct Running(std::process::Child);

#[cfg(unix)]
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
fn helper_request(sock: &Path, line: &str) -> Option<Value> {
    let mut stream = UnixStream::connect(sock).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    stream.write_all(line.as_bytes()).ok()?;
    stream.write_all(b"\n").ok()?;
    stream.flush().ok()?;
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).ok()?;
    serde_json::from_str(reply.trim()).ok()
}

#[cfg(unix)]
#[test]
fn live_helper_count_exts_and_t2_decoy_hm_trim() {
    let helper = PathBuf::from(hyp_bin())
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: {} is not built", helper.display());
        return;
    }

    let f = Fixture::new("live-w22-1b");
    // T11-style count scopes: 17 .rs in storage, 12 .rs in ledger, 5 .rs in transport.
    for i in 0..17 {
        f.write(
            &format!("crates/storage/src/mod_000/eunit_{i:02}.rs"),
            "pub fn raw_read() { unsafe { core::ptr::read(0 as *const u8) }; }\n",
        );
    }
    for i in 0..12 {
        f.write(
            &format!("services/ledger/src/mod_000/eunit_{i:02}.rs"),
            "pub fn seal_raw() { unsafe { core::ptr::read(0 as *const u8) }; }\n",
        );
    }
    for i in 0..5 {
        f.write(
            &format!("crates/transport/src/mod_000/eunit_{i:02}.rs"),
            "pub fn wire_raw() { unsafe { core::ptr::read(0 as *const u8) }; }\n",
        );
    }
    // T2-style symbol query: 1 real [def] + 240 import/comment decoys across 8 shard dirs.
    f.write(
        "crates/storage/src/lease_coordinator.rs",
        "//! Distributed shard lease.\n\n\
         pub struct ShardLeaseCoordinator {\n\
             pub epoch_id: u64,\n\
             pub quorum_size: usize,\n\
             pub renew_interval_ms: u64,\n\
             pub fencing_token: u128,\n\
         }\n",
    );
    let shards = [
        "crates/merkle/src/mod_000",
        "crates/storage/src/mod_000",
        "crates/telemetry/src/mod_000",
        "scripts/ops/src/mod_000",
        "services/auth/src/mod_000",
        "services/gateway/src/mod_000",
        "services/indexer/src/mod_000",
        "web/dashboard/src/mod_000",
    ];
    for (s_idx, shard) in shards.iter().enumerate() {
        for i in 0..20 {
            f.write(
                &format!("{shard}/imp_{s_idx}_{i:02}.rs"),
                "use crate::storage::ShardLeaseCoordinator;\npub fn noop() {}\n",
            );
        }
        for i in 0..10 {
            f.write(
                &format!("{shard}/doc_{s_idx}_{i:02}.py"),
                "// See crate::storage::ShardLeaseCoordinator for lease invariants.\nx = 1\n",
            );
        }
    }

    let state = Fixture::new("live-w22-1b-state");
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
        if let Some(info) = helper_request(&sock, r#"{"id":1,"op":"info"}"#)
            && info["ok"] == true
            && info["coverage"] == "complete"
        {
            break;
        }
        assert!(Instant::now() < until, "helper did not become ready");
        thread::sleep(Duration::from_millis(25));
    }

    let root = f.path("");
    let on = run_hyp(&sock, false, &["root", "content", "on", &root]);
    assert_eq!(on.status.code(), Some(0), "{}", stderr_str(&on));

    // 1. Live helper `-c`: exact `exts=rs:17` and `exts=rs:12`, omitted on `5`-file scope.
    let storage = f.path("crates/storage");
    let ledger = f.path("services/ledger");
    let transport = f.path("crates/transport");
    let out_cnt = run_hyp(&sock, true, &["g", "-c", r"unsafe \{", &storage]);
    assert_eq!(out_cnt.status.code(), Some(0), "{}", stderr_str(&out_cnt));
    let toon_cnt = stdout_str(&out_cnt);
    assert!(
        toon_cnt.contains("m=17 files=17 exact exts=rs:17"),
        "{toon_cnt}"
    );
    assert!(!toon_cnt.contains("mod_000"), "{toon_cnt}");

    let out_multi = run_hyp(
        &sock,
        true,
        &["g", "-c", r"unsafe \{", &storage, &ledger, &transport],
    );
    assert_eq!(
        out_multi.status.code(),
        Some(0),
        "{}",
        stderr_str(&out_multi)
    );
    let toon_multi = stdout_str(&out_multi);
    assert!(toon_multi.contains("exts=rs:17"), "{toon_multi}");
    assert!(toon_multi.contains("exts=rs:12"), "{toon_multi}");
    assert!(!toon_multi.contains("exts=rs:5"), "{toon_multi}");

    // 2. Live helper `T2`: 1 X-Ray expanded [def] + >=20 imports_omitted trims all 8 decoy `# hm` lines!
    let out_t2 = run_hyp(&sock, true, &["g", "ShardLeaseCoordinator", &root]);
    assert_eq!(out_t2.status.code(), Some(0), "{}", stderr_str(&out_t2));
    let toon_t2 = stdout_str(&out_t2);
    assert!(
        toon_t2.contains("crates/storage/src/lease_coordinator.rs [def]:"),
        "{toon_t2}"
    );
    assert!(
        toon_t2.contains("epoch_id") && toon_t2.contains("fencing_token"),
        "{toon_t2}"
    );
    let parsed_t2 = parse_toon_grep(&toon_t2).expect("parse live T2 TOON");
    assert!(
        parsed_t2["imports_omitted"].as_u64().unwrap_or(0) >= 20,
        "{toon_t2}"
    );
    assert!(
        !toon_t2.contains("\n# hm "),
        "live T2 decoy-only # hm rows must be suppressed:\n{toon_t2}"
    );
}
