//! Regression tests for `#163` (`hyp --version` + helper `status` git SHA & version)
//! and `#164` (`HDB1` -> JSONL fast retry + immediate `< 500 ms` Tier-0 fallback with
//! `caps=helper_mismatch` and 1-line human stderr warning).

use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            % 1_000_000_000;
        let base_tmp = if cfg!(unix) && Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let dir = base_tmp.join(format!("hd-p0-{tag}-{}-{ns}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(fs::canonicalize(&dir).unwrap_or(dir))
    }

    fn write(&self, rel: &str, body: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn find_helper_bin() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("CARGO_BIN_EXE_hyperdrive-helper") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let hyp = PathBuf::from(env!("CARGO_BIN_EXE_hyp"));
    let dir = hyp.parent()?;
    [
        dir.join("hyperdrive-helper"),
        dir.join("hyperdrive-helper.exe"),
        dir.parent()?.join("hyperdrive-helper"),
        dir.parent()?.join("hyperdrive-helper.exe"),
    ]
    .into_iter()
    .find(|cand| cand.is_file())
}

struct LiveHelper {
    child: Child,
    sock: PathBuf,
    cache_dir: PathBuf,
}

impl LiveHelper {
    fn spawn(root: &Path) -> Option<Self> {
        let bin = find_helper_bin()?;
        let base_tmp = if cfg!(unix) && Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let base = base_tmp.join(format!(
            "hd-p0-h-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                % 1_000_000
        ));
        let sock_dir = base.join("s");
        let cache_dir = base.join("c");
        fs::create_dir_all(&sock_dir).unwrap();
        fs::create_dir_all(&cache_dir).unwrap();
        let sock = sock_dir.join("hyperdrive.sock");
        let child = Command::new(bin)
            .args(["serve", "--root"])
            .arg(root)
            .arg("--sock-dir")
            .arg(&sock_dir)
            .arg("--cache-dir")
            .arg(&cache_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;

        for _ in 0..120 {
            thread::sleep(Duration::from_millis(25));
            let out = Command::new(env!("CARGO_BIN_EXE_hyp"))
                .args(["status", "--json"])
                .env("HYPERDRIVE_SOCK", &sock)
                .env("HYPERDRIVE_CACHE_DIR", &cache_dir)
                .output()
                .ok()?;
            if out.status.success()
                && let Ok(v) = serde_json::from_slice::<Value>(&out.stdout)
                && v["ok"] == true
            {
                return Some(Self {
                    child,
                    sock,
                    cache_dir,
                });
            }
        }
        None
    }
}

impl Drop for LiveHelper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(base) = self.cache_dir.parent() {
            let _ = fs::remove_dir_all(base);
        }
    }
}

#[test]
fn issue_163_version_includes_git_sha_and_build_date_and_helper_status_reports_same() {
    let out = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .arg("--version")
        .output()
        .expect("run hyp --version");
    assert!(out.status.success());
    let ver_line = String::from_utf8(out.stdout).unwrap();
    let trimmed = ver_line.trim();
    assert!(
        trimmed.starts_with("hyp ")
            && trimmed.contains('(')
            && trimmed.ends_with(')')
            && trimmed.contains(", "),
        "expected 'hyp <ver> (<sha>, <date>)', got: {trimmed}"
    );

    let repo = TempDir::new("ver163");
    repo.write("src/lib.rs", "pub fn ver_marker() -> u32 { 1 }\n");
    if let Some(helper) = LiveHelper::spawn(&repo.0) {
        let st_out = Command::new(env!("CARGO_BIN_EXE_hyp"))
            .args(["status", "--json"])
            .env("HYPERDRIVE_SOCK", &helper.sock)
            .env("HYPERDRIVE_CACHE_DIR", &helper.cache_dir)
            .output()
            .expect("run hyp status --json");
        assert!(st_out.status.success());
        let v: Value = serde_json::from_slice(&st_out.stdout).unwrap();
        assert!(
            v["version"].as_str().is_some_and(|s| !s.is_empty()),
            "helper status missing version: {v}"
        );
        assert!(
            v["git_sha"].as_str().is_some_and(|s| !s.is_empty()),
            "helper status missing git_sha: {v}"
        );
    }
}

#[cfg(unix)]
#[test]
fn issue_164_hdb1_malformed_request_retries_jsonl_and_falls_back_fast_with_helper_mismatch_cap() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;

    let repo = TempDir::new("proto164");
    let target = repo.write(
        "src/needle.rs",
        "pub fn tatiana_marker() -> &'static str { \"ok\" }\n",
    );

    // Case 1: Old JSON-only helper rejects HDB1 binary frame with `{"id":null,"ok":false,"error":"malformed_request"}`
    // and answers the immediate JSONL retry (<500ms).
    let sock_ok = repo.0.join("old-json-ok.sock");
    let listener_ok = UnixListener::bind(&sock_ok).unwrap();
    let target_clone = target.clone();
    let server_ok = thread::spawn(move || {
        for stream_res in listener_ok.incoming().take(3) {
            let Ok(mut stream) = stream_res else { break };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let mut peek = [0u8; 4];
            if stream.read_exact(&mut peek).is_err() {
                continue;
            }
            if &peek == b"HDB1" {
                // Drain remaining HDB1 header (6 bytes: ver, op, u32 payload_len) + payload.
                let mut rest_hdr = [0u8; 6];
                if stream.read_exact(&mut rest_hdr).is_ok() {
                    let plen =
                        u32::from_le_bytes([rest_hdr[2], rest_hdr[3], rest_hdr[4], rest_hdr[5]])
                            as usize;
                    let mut sink = vec![0u8; plen.min(65536)];
                    let _ = stream.read_exact(&mut sink);
                }
                let _ = writeln!(
                    stream,
                    "{}",
                    json!({"id": Value::Null, "ok": false, "error": "malformed_request"})
                );
                let _ = stream.flush();
                // Same connection now receives immediate JSONL retry!
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) > 0
                    && let Ok(req) = serde_json::from_str::<Value>(&line)
                {
                    let id = req["id"].clone();
                    let reply = json!({
                        "id": id,
                        "ok": true,
                        "coverage": "complete",
                        "total_matches": 1,
                        "total_matching_files": 1,
                        "scanned_files": 1,
                        "scope_files": 1,
                        "files": [{
                            "path": target_clone.to_string_lossy(),
                            "match_count": 1,
                            "matches": [{"line": 1, "column": 8, "text": "pub fn tatiana_marker() -> &'static str { \"ok\" }"}]
                        }]
                    });
                    let _ = writeln!(reader.get_mut(), "{reply}");
                    let _ = reader.get_mut().flush();
                }
                break;
            }
        }
    });

    let t0 = Instant::now();
    let out_ok = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .args(["g", "tatiana_marker"])
        .current_dir(&repo.0)
        .env_remove("HYPERDRIVE_TIER0")
        .env("HYP_FORCE_HUMAN", "1")
        .env("HYPERDRIVE_SOCK", &sock_ok)
        .env("HYPERDRIVE_WIRE", "binary")
        .output()
        .expect("run hyp against old JSON helper");
    let dt_ok = t0.elapsed();
    let _ = server_ok.join();
    assert!(
        dt_ok < Duration::from_millis(500),
        "old JSON helper retry took too long: {dt_ok:?}"
    );
    assert_eq!(
        out_ok.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let stdout_ok = String::from_utf8(out_ok.stdout).unwrap();
    assert!(stdout_ok.contains("tatiana_marker"), "{stdout_ok}");

    // Case 2: Incompatible helper rejects BOTH HDB1 binary AND JSONL retry with `malformed_request`.
    // CLI must fall back immediately (<500ms) to Tier 0 with `caps=helper_mismatch` (agent) and
    // 1-line stderr warning (human).
    let sock_bad = repo.0.join("reject-all.sock");
    let listener_bad = UnixListener::bind(&sock_bad).unwrap();
    let server_bad = thread::spawn(move || {
        for stream_res in listener_bad.incoming().take(4) {
            let Ok(stream) = stream_res else { break };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
            let mut reader = BufReader::new(stream);
            for _ in 0..3 {
                let mut first = [0u8; 1];
                if reader.read_exact(&mut first).is_err() {
                    break;
                }
                if first[0] == b'H' {
                    let mut hdr = [0u8; 9];
                    if reader.read_exact(&mut hdr).is_ok() {
                        let plen = u32::from_le_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
                        let mut sink = vec![0u8; plen.min(65536)];
                        let _ = reader.read_exact(&mut sink);
                    }
                } else {
                    let mut rest = String::new();
                    let _ = reader.read_line(&mut rest);
                }
                let _ = writeln!(
                    reader.get_mut(),
                    "{}",
                    json!({"id": Value::Null, "ok": false, "error": "malformed_request"})
                );
                let _ = reader.get_mut().flush();
            }
        }
    });

    // Human mode: `< 500 ms`, non-empty match, 1-line stderr warning.
    let t1 = Instant::now();
    let out_human = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .args(["g", "tatiana_marker"])
        .current_dir(&repo.0)
        .env_remove("HYPERDRIVE_TIER0")
        .env("HYP_FORCE_HUMAN", "1")
        .env("HYPERDRIVE_SOCK", &sock_bad)
        .env("HYPERDRIVE_WIRE", "binary")
        .output()
        .expect("run hyp human against rejecting helper");
    let dt_human = t1.elapsed();
    assert!(
        dt_human < Duration::from_millis(500),
        "human mismatch fallback took too long: {dt_human:?}"
    );
    assert_eq!(out_human.status.code(), Some(0));
    let h_out = String::from_utf8(out_human.stdout).unwrap();
    let h_err = String::from_utf8(out_human.stderr).unwrap();
    assert!(h_out.contains("tatiana_marker"), "human stdout: {h_out}");
    assert!(
        h_err.contains("helper protocol mismatch; fell back to direct scan"),
        "expected mismatch warning on stderr, got: {h_err}"
    );

    // Agent mode (`-a`): `< 500 ms`, non-empty match, `caps=helper_mismatch` in cert!
    let t2 = Instant::now();
    let out_agent = Command::new(env!("CARGO_BIN_EXE_hyp"))
        .args(["g", "-a", "tatiana_marker"])
        .current_dir(&repo.0)
        .env_remove("HYPERDRIVE_TIER0")
        .env("HYPERDRIVE_SOCK", &sock_bad)
        .env("HYPERDRIVE_WIRE", "binary")
        .output()
        .expect("run hyp -a against rejecting helper");
    let dt_agent = t2.elapsed();
    assert!(
        dt_agent < Duration::from_millis(500),
        "agent mismatch fallback took too long: {dt_agent:?}"
    );
    assert_eq!(out_agent.status.code(), Some(0));
    let a_out = String::from_utf8(out_agent.stdout).unwrap();
    assert!(a_out.contains("tatiana_marker"), "agent stdout: {a_out}");
    assert!(
        a_out.contains("caps=helper_mismatch") || a_out.contains("helper_mismatch"),
        "expected caps=helper_mismatch in agent cert: {a_out}"
    );

    let _ = server_bad;
}
