//! End-to-end integration tests for `EXP-W25-6` (`blast_exact_indent_16_sites`):
//! 1. Multi-line `# DEF` (`xray_lines`) and `# IMPL` (`slice_lines`) preserve exact leading
//!    indentation (up to 24 columns, `\t` -> 4 spaces) so verbatim `patch --old` copies succeed
//!    without follow-up `slice`/`Read` retries.
//! 2. Single-line `# IN`, `# TEST`, and `# OUT` remain trimmed and compact.
//! 3. `EDIT_READY_MAX_SITES` raised from `12` to `16` keeps medium polymorphic refactors (`13..=16`
//!    sites) edit-ready while dropping `@hash8` above `16` sites.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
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
            "hd-w25bi-{tag}-{}-{}",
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

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.0.join(rel)).unwrap()
    }

    fn path(&self, rel: &str) -> String {
        self.0.join(rel).to_string_lossy().into_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct HelperChild(Child);

impl Drop for HelperChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_helper(
    root: &Path,
    sock_dir: &Path,
    cache_dir: &Path,
    wait_complete: bool,
) -> Option<(HelperChild, PathBuf)> {
    let helper = Path::new(env!("CARGO_BIN_EXE_hyp"))
        .parent()?
        .join("hyperdrive-helper");
    if !helper.is_file() {
        return None;
    }
    let child = HelperChild(
        Command::new(helper)
            .args([
                "serve",
                "--root",
                root.to_str().unwrap(),
                "--sock-dir",
                sock_dir.to_str().unwrap(),
                "--cache-dir",
                cache_dir.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let sock = sock_dir.join("hyperdrive.sock");
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(mut s) = UnixStream::connect(&sock) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            if writeln!(s, "{{\"id\":1,\"op\":\"info\"}}").is_ok() {
                let mut line = String::new();
                if BufReader::new(s).read_line(&mut line).is_ok()
                    && let Ok(v) = serde_json::from_str::<Value>(&line)
                    && v["ok"] == true
                    && (!wait_complete || v["coverage"] == "complete")
                {
                    return Some((child, sock));
                }
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("helper did not become ready at {}", sock.display());
}

fn hyp_cmd(
    cwd: &Path,
    sock: &Path,
    fmt: Option<&str>,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .current_dir(cwd)
        .env("HYPERDRIVE_SOCK", sock)
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .env("CLAUDECODE", "1")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        if var != "CLAUDECODE" {
            cmd.env_remove(var);
        }
    }
    if let Some(f) = fmt {
        cmd.env("HYP_AGENT_FORMAT", f);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run hyp")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn extract_block_lines(toon: &str, section_hdr: &str, file_prefix: &str) -> Vec<String> {
    let sec_start = toon.find(section_hdr).expect("section header");
    let sec = &toon[sec_start..];
    let blk_rel = sec.find(file_prefix).expect("file header");
    let after_hdr = &sec[blk_rel..];
    let mut lines = Vec::new();
    for line in after_hdr.lines().skip(1) {
        if line.starts_with('#') || line.contains(" [") {
            break;
        }
        if let Some(pos) = line.find([':', '-', '~'])
            && line[..pos].bytes().all(|b| b.is_ascii_digit())
        {
            lines.push(line[pos + 1..].to_owned());
        }
    }
    lines
}

#[test]
fn blast_def_and_impl_preserve_exact_indent_and_support_16_sites() {
    let f = Fixture::new("tier0");
    f.write(
        "crates/merkle/src/sig_verifier.rs",
        "pub trait QuorumSignatureVerifier {\n    fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool;\n}\n",
    );
    f.write(
        "crates/merkle/src/ed25519_adapter.rs",
        concat!(
            "use crate::sig_verifier::QuorumSignatureVerifier;\n\n",
            "pub struct Ed25519Quorum {\n",
            "    pub key_epoch: u64,\n",
            "}\n\n",
            "impl QuorumSignatureVerifier for Ed25519Quorum {\n",
            "    fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool {\n",
            "        !digest.is_empty() && epoch >= self.key_epoch\n",
            "    }\n",
            "}\n",
        ),
    );
    f.write(
        "crates/merkle/src/mldsa_adapter.rs",
        concat!(
            "use crate::sig_verifier::QuorumSignatureVerifier;\n\n",
            "pub struct MlDsaQuorum;\n\n",
            "impl QuorumSignatureVerifier for MlDsaQuorum {\n",
            "    fn verify_quorum_sig(&self, _digest: &[u8; 32], epoch: u64) -> bool {\n",
            "        epoch >= 4\n",
            "    }\n",
            "}\n",
        ),
    );
    for i in 0..4 {
        f.write(
            &format!("services/prod_{i}/src/use_{i}.rs"),
            &format!(
                "pub fn prod_{i}(v: &dyn QuorumSignatureVerifier, d: &[u8; 32], e: u64) -> bool {{\n    v.verify_quorum_sig(d, e)\n}}\n"
            ),
        );
    }
    f.write(
        "tests/quorum_sig_test.rs",
        "#[test]\nfn checks_sig(v: &dyn QuorumSignatureVerifier) {\n    assert!(v.verify_quorum_sig(&[1; 32], 5));\n}\n",
    );

    let sock = f.path("missing/hyperdrive.sock");
    let root = f.path("");

    // 1. Trait blast (`defs=1 impls=2 in=8 test=2` -> `1+2+8+2+2` = 15 <= 16 -> STILL edit-ready!).
    let out_trait = hyp_cmd(
        &f.0,
        Path::new(&sock),
        None,
        &[],
        &["blast", "QuorumSignatureVerifier", &root],
    );
    assert_eq!(out_trait.status.code(), Some(0), "{out_trait:?}");
    let trait_txt = stdout_str(&out_trait);
    assert!(
        trait_txt.contains("crates/merkle/src/sig_verifier.rs [1-3@"),
        "expected @hash8 on # DEF for 15 <= 16 sites:\n{trait_txt}"
    );
    let impl_copied = extract_block_lines(
        &trait_txt,
        "# IMPL count=2",
        "crates/merkle/src/ed25519_adapter.rs [7-11@",
    );
    assert_eq!(
        impl_copied,
        vec![
            "impl QuorumSignatureVerifier for Ed25519Quorum {",
            "    fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool {",
            "        !digest.is_empty() && epoch >= self.key_epoch",
            "    }",
            "}",
        ],
        "multi-line # IMPL must preserve exact 4/8-space indentation:\n{trait_txt}"
    );

    // 2. Method blast `# DEF`: copy verbatim multi-line indented block from TOON directly into `patch --old`!
    let out_meth = hyp_cmd(
        &f.0,
        Path::new(&sock),
        None,
        &[],
        &["blast", "verify_quorum_sig", &root],
    );
    assert_eq!(out_meth.status.code(), Some(0));
    let meth_txt = stdout_str(&out_meth);
    let def_copied = extract_block_lines(
        &meth_txt,
        "# DEF resolution=polymorphic count=3",
        "crates/merkle/src/ed25519_adapter.rs [8-10@",
    );
    assert!(
        def_copied.windows(3).any(|w| w
            == [
                "    fn verify_quorum_sig(&self, digest: &[u8; 32], epoch: u64) -> bool {",
                "        !digest.is_empty() && epoch >= self.key_epoch",
                "    }",
            ]),
        "multi-line # DEF must preserve exact 4/8-space indentation:\n{meth_txt}"
    );

    let old_blk = def_copied.join("\n");
    let new_blk = old_blk.replace(
        "epoch >= self.key_epoch",
        "epoch >= self.key_epoch && digest[0] != 0",
    );
    let patched = hyp_cmd(
        &f.0,
        Path::new(&sock),
        None,
        &[],
        &[
            "patch",
            "crates/merkle/src/ed25519_adapter.rs",
            "--old",
            &old_blk,
            "--new",
            &new_blk,
            "--verify",
            "echo 'patch_cas_exact_ok'",
        ],
    );
    assert_eq!(
        patched.status.code(),
        Some(0),
        "verbatim patch from blast # DEF failed: {}",
        String::from_utf8_lossy(&patched.stderr)
    );
    assert!(
        f.read("crates/merkle/src/ed25519_adapter.rs")
            .contains("        !digest.is_empty() && epoch >= self.key_epoch && digest[0] != 0")
    );

    // Single-line `# IN` and `# TEST` stay trimmed (zero bloated indentation prefix).
    assert!(
        meth_txt.contains("services/prod_0/src/use_0.rs:\n2:v.verify_quorum_sig(d, e)  // @"),
        "expected compact trimmed # IN row:\n{meth_txt}"
    );
    assert!(
        !meth_txt.contains("2:    v.verify_quorum_sig"),
        "{meth_txt}"
    );
    assert!(
        meth_txt.contains(
            "tests/quorum_sig_test.rs:\n3:assert!(v.verify_quorum_sig(&[1; 32], 5));  // @"
        ),
        "expected compact trimmed # TEST row:\n{meth_txt}"
    );

    // 3. JSON mode `def.items[].lines` also carries exact indentation.
    let out_j = hyp_cmd(
        &f.0,
        Path::new(&sock),
        Some("json"),
        &[],
        &["blast", "verify_quorum_sig", &root],
    );
    assert_eq!(out_j.status.code(), Some(0));
    let jv: Value = serde_json::from_str(stdout_str(&out_j).trim()).unwrap();
    let ed_lines = jv["def"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["path"] == "crates/merkle/src/ed25519_adapter.rs")
        .unwrap()["lines"]
        .as_array()
        .unwrap();
    assert!(
        ed_lines.iter().any(|v| v
            .as_str()
            .is_some_and(|s| s.starts_with("9-        !digest.is_empty()"))),
        "JSON def lines must preserve leading indentation: {ed_lines:?}"
    );

    // 4. Pushing total sites > 16 drops `@hash8` stamps cleanly.
    for i in 4..7 {
        f.write(
            &format!("services/prod_{i}/src/use_{i}.rs"),
            &format!(
                "pub fn prod_{i}(v: &dyn QuorumSignatureVerifier, d: &[u8; 32], e: u64) -> bool {{\n\
                     v.verify_quorum_sig(d, e)\n\
                 }}\n"
            ),
        );
    }
    let out_over = hyp_cmd(
        &f.0,
        Path::new(&sock),
        None,
        &[],
        &["blast", "QuorumSignatureVerifier", &root],
    );
    assert_eq!(out_over.status.code(), Some(0));
    assert!(!stdout_str(&out_over).contains('@'), "{out_over:?}");
}

#[test]
fn live_helper_blast_preserves_tabs_caps_deep_indent_and_redacts_secrets() {
    let f = Fixture::new("live");
    f.write(
        "pkg/verify.rs",
        "pub trait Signer {\n    fn sign_frame(&self, epoch: u64) -> bool;\n}\n\n\
         pub struct LiveSigner;\n\n\
         impl Signer for LiveSigner {\n\
         \tfn sign_frame(&self, epoch: u64) -> bool {\n\
         \t\tlet secret = \"sk_live_BLAST_SECRET_NEVER_LEAK_99\";\n\
         \t\tepoch > 0 && !secret.is_empty()\n\
         \t}\n\
         }\n",
    );
    f.write(
        "pkg/deep.rs",
        &format!(
            "pub fn nested_wrapper() -> bool {{\n\
             {}deep_gate(42)\n\
             }}\n\
             {}pub fn deep_gate(n: u64) -> bool {{\n\
             {}n > 1\n\
             {}}}\n",
            " ".repeat(30),
            " ".repeat(28),
            " ".repeat(32),
            " ".repeat(28),
        ),
    );
    let sock_dir = f.0.join(".sock");
    let cache_dir = f.0.join(".cache");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    let Some((_child, sock)) = spawn_helper(&f.0, &sock_dir, &cache_dir, true) else {
        return;
    };

    let root = f.path("");
    let out_signer = hyp_cmd(&f.0, &sock, None, &[], &["blast", "Signer", &root]);
    assert_eq!(out_signer.status.code(), Some(0));
    let txt = stdout_str(&out_signer);
    assert!(
        txt.contains("8-    fn sign_frame(&self, epoch: u64) -> bool {"),
        "{txt}"
    );
    assert!(
        txt.contains("10-        epoch > 0 && !secret.is_empty()"),
        "{txt}"
    );
    assert!(!txt.contains("sk_live_BLAST_SECRET_NEVER_LEAK"), "{txt}");
    assert!(txt.contains("<REDACTED>"), "{txt}");

    let out_deep = hyp_cmd(&f.0, &sock, None, &[], &["blast", "deep_gate", &root]);
    assert_eq!(out_deep.status.code(), Some(0));
    let deep_txt = stdout_str(&out_deep);
    assert!(
        deep_txt.contains(&format!("4~{}pub fn deep_gate", " ".repeat(24))),
        "indentation > 24 spaces must clamp at 24 with `~` sigil:\n{deep_txt}"
    );
    assert!(
        !deep_txt.contains(&format!("4~{}", " ".repeat(28))),
        "{deep_txt}"
    );
}

#[test]
fn cold_start_blast_and_grep_wait_for_building_helper_and_fallback_with_no_wait() {
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct MockHelper {
        sock: PathBuf,
        stop: Arc<AtomicBool>,
        join: Option<thread::JoinHandle<()>>,
    }

    impl Drop for MockHelper {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = UnixStream::connect(&self.sock);
            if let Some(j) = self.join.take() {
                let _ = j.join();
            }
        }
    }

    fn spawn_mock_building(
        sock: PathBuf,
        root: String,
        building_count: usize,
        seen: Arc<AtomicUsize>,
    ) -> MockHelper {
        let listener = UnixListener::bind(&sock).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = stop.clone();
        let sock_srv = sock.clone();
        let join = thread::spawn(move || {
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((stream, _)) = listener.accept() else {
                    break;
                };
                if stop_srv.load(Ordering::Acquire) {
                    break;
                }
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) {
                    let req: Value = serde_json::from_str(&line).unwrap();
                    let id = req["id"].as_u64().unwrap();
                    let n = seen.fetch_add(1, Ordering::AcqRel);
                    let reply = if n < building_count {
                        serde_json::json!({
                            "id": id,
                            "ok": true,
                            "b": root,
                            "m": 0,
                            "us": 0,
                            "f": [],
                            "cov": "building",
                            "sr": "coverage_unverified"
                        })
                    } else if req["pattern"] == "Signer" {
                        serde_json::json!({
                            "id": id,
                            "ok": true,
                            "b": root,
                            "m": 1,
                            "total_matching_files": 1,
                            "us": 50,
                            "f": [["pkg/verify.rs", 1, ["1:pub trait Signer {"]]]
                        })
                    } else {
                        serde_json::json!({
                            "id": id,
                            "ok": true,
                            "b": root,
                            "m": 0,
                            "total_matching_files": 0,
                            "us": 20,
                            "f": []
                        })
                    };
                    if writeln!(writer, "{reply}").is_err() || writer.flush().is_err() {
                        break;
                    }
                    line.clear();
                }
            }
            let _ = fs::remove_file(&sock_srv);
        });
        MockHelper {
            sock,
            stop,
            join: Some(join),
        }
    }

    let f = Fixture::new("cold");
    f.write(
        "pkg/verify.rs",
        "pub trait Signer {\n    fn sign_frame(&self, epoch: u64) -> bool;\n}\n",
    );
    let sock_dir = f.0.join("s");
    fs::create_dir_all(&sock_dir).unwrap();
    let root = f.path("").trim_end_matches('/').to_owned();

    // 1. Wait path: `hyp blast Signer <root>` waits past 3 `"cov":"building","sr":"coverage_unverified"` replies.
    let sock_wait = sock_dir.join("wait.sock");
    let seen_wait = Arc::new(AtomicUsize::new(0));
    {
        let _mock = spawn_mock_building(sock_wait.clone(), root.clone(), 3, seen_wait.clone());
        let out_wait = hyp_cmd(&f.0, &sock_wait, None, &[], &["blast", "Signer", &root]);
        assert_eq!(out_wait.status.code(), Some(0), "{out_wait:?}");
        assert!(
            stdout_str(&out_wait).contains("pub trait Signer {"),
            "{out_wait:?}"
        );
    }
    assert!(
        seen_wait.load(Ordering::Acquire) >= 4,
        "expected base-wait polling past 3 building replies, saw {}",
        seen_wait.load(Ordering::Acquire)
    );

    // 2. `--no-wait` path: helper returning `"cov":"building","sr":"coverage_unverified"` falls back to Tier 0.
    let sock_nw = sock_dir.join("nowait.sock");
    let seen_nw = Arc::new(AtomicUsize::new(0));
    {
        let _mock = spawn_mock_building(sock_nw.clone(), root.clone(), usize::MAX, seen_nw.clone());
        let out_nw = hyp_cmd(
            &f.0,
            &sock_nw,
            None,
            &[],
            &["blast", "Signer", "--no-wait", &root],
        );
        assert_eq!(out_nw.status.code(), Some(0), "{out_nw:?}");
        assert!(stdout_str(&out_nw).contains("pub trait Signer {"));

        let out_g = hyp_cmd(
            &f.0,
            &sock_nw,
            None,
            &[],
            &["g", "--no-wait", "Signer", &root],
        );
        assert_eq!(out_g.status.code(), Some(0), "{out_g:?}");
        assert!(stdout_str(&out_g).contains("pub trait Signer {"));
    }

    // 3. Unwaited real `hyperdrive-helper` (`wait_complete = false`): racing `hyp blast` right
    //    after socket bind must deterministically succeed (rc = 0 via wait or Tier 0 fallback).
    let live_root = f.0.join("live_race");
    let sock_dir2 = f.0.join("s2");
    let cache_dir2 = f.0.join("c2");
    fs::create_dir_all(live_root.join("pkg")).unwrap();
    fs::create_dir_all(&sock_dir2).unwrap();
    fs::create_dir_all(&cache_dir2).unwrap();
    fs::write(
        live_root.join("pkg/verify.rs"),
        "pub trait Signer {\n    fn sign_frame(&self, epoch: u64) -> bool;\n}\n",
    )
    .unwrap();
    if let Some((_child, sock2)) = spawn_helper(&live_root, &sock_dir2, &cache_dir2, false) {
        let out_race = hyp_cmd(
            &live_root,
            &sock2,
            None,
            &[],
            &["blast", "Signer", live_root.to_str().unwrap()],
        );
        assert_eq!(out_race.status.code(), Some(0), "{out_race:?}");
        assert!(stdout_str(&out_race).contains("pub trait Signer {"));
    }
}
