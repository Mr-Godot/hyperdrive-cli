//! End-to-end verification for Wave-29 (`EXP-W29-1`):
//! 1. Single-file `per_file = 25` revival when `-m` is omitted (`per_file_auto`) across both
//!    Tier 0 and live `hyperdrive-helper` (with explicit `-m 3` and directory-scope `3` preserved).
//! 2. Same-file multi-branch hub promotion (`2..=16` branches, including 10-branch `T21` queries
//!    and branches that also match in another file) up to `(3 + num_branches).min(12)`.
//! 3. Small-set (`<= 6` files, `m <= 24`) multi-branch unclip up to `8` matches/file (`<= +1,200 B`)
//!    with secret redaction and `0 B` single-branch directory invariance.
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
            "hd-w29-bp-{tag}-{}-{}",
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

fn hyp_json(sock: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.args(args)
        .env("HYPERDRIVE_SOCK", sock)
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    cmd.env("CLAUDECODE", "1").env("HYP_AGENT_FORMAT", "json");
    cmd.output().expect("run hyp json")
}

fn hyp_toon(sock: &Path, cwd: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(cwd)
        .args(args)
        .env("HYPERDRIVE_SOCK", sock)
        .env_remove("HYPERDRIVE_TIER0")
        .env_remove("HYPERDRIVE_NO_TIER0")
        .env_remove("HYP_FORCE_HUMAN")
        .env_remove("HYP_AGENT_FORMAT")
        .stdin(Stdio::null());
    for var in AGENT_VARS {
        cmd.env_remove(var);
    }
    cmd.env("CLAUDECODE", "1");
    cmd.output().expect("run hyp toon")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn json_reply(out: &Output) -> Value {
    let text = stdout(out);
    serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("invalid json ({e}): {text}"))
}

fn count_match_lines(lines: &[Value]) -> usize {
    lines
        .iter()
        .filter(|v| {
            let s = v.as_str().unwrap_or("");
            let digits = s.bytes().take_while(u8::is_ascii_digit).count();
            digits > 0 && s.as_bytes().get(digits) == Some(&b':')
        })
        .count()
}

fn find_file_row<'a>(v: &'a Value, suffix: &str) -> &'a Value {
    v["f"]
        .as_array()
        .unwrap_or_else(|| panic!("missing f array in {v}"))
        .iter()
        .find(|row| {
            row[0]
                .as_str()
                .is_some_and(|rel| rel == suffix || rel.ends_with(suffix))
        })
        .unwrap_or_else(|| panic!("missing file {suffix} in {v}"))
}

fn helper_binary() -> Option<PathBuf> {
    let hyp = PathBuf::from(env!("CARGO_BIN_EXE_hyp"));
    let dir = hyp.parent()?;
    let name = format!("hyperdrive-helper{}", std::env::consts::EXE_SUFFIX);
    let candidate = dir.join(name);
    candidate.exists().then_some(candidate)
}

fn helper_rpc(sock: &Path, req: Value) -> Option<Value> {
    let mut stream = UnixStream::connect(sock).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut line = serde_json::to_string(&req).unwrap();
    line.push('\n');
    stream.write_all(line.as_bytes()).ok()?;
    let mut out = String::new();
    BufReader::new(stream).read_line(&mut out).ok()?;
    serde_json::from_str(out.trim()).ok()
}

fn spawn_helper(sock_dir: &Path, cache_dir: &Path, root: &Path) -> Option<(Running, PathBuf)> {
    let bin = helper_binary()?;
    let child = Command::new(bin)
        .arg("serve")
        .arg("--root")
        .arg(root)
        .arg("--sock-dir")
        .arg(sock_dir)
        .arg("--cache-dir")
        .arg(cache_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let guard = Running(child);
    let sock = sock_dir.join("hyperdrive.sock");

    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Some(info) = helper_rpc(&sock, serde_json::json!({"id": 1, "op": "info"}))
            && info["ok"] == true
            && info["coverage"] == "complete"
        {
            return Some((guard, sock));
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    panic!("helper did not finish indexing {}", root.display());
}

fn populate_w29_repo(f: &Fixture) {
    // 1. Single-file & T23 fixture: 18 `EXCL_` / `exclusion_*` / `ScanFrame::Exclusion` lines in
    //    `crates/hyperdrive-linux/src/broker_proto.rs` (`<= 25`).
    let mut proto = String::new();
    proto.push_str("pub const EXCL_NONE: u8 = 0;\n");
    proto.push_str("pub const EXCL_PERMISSION: u8 = 1;\n");
    proto.push_str("pub const EXCL_OWN_CACHE: u8 = 2;\n");
    proto.push_str("pub const EXCL_SNAPSHOT: u8 = 3;\n");
    proto.push_str("pub const EXCL_MOUNT_BOUNDARY: u8 = 4;\n");
    proto.push_str("pub const EXCL_UNSUPPORTED: u8 = 5;\n");
    proto.push_str("pub enum ScanFrame {\n");
    proto.push_str("    Entry { ino: u64 },\n");
    proto.push_str("    Exclusion { code: u8, path: String },\n");
    proto.push_str("}\n");
    proto.push_str("pub fn exclusion_code_to_str(code: u8) -> &'static str {\n");
    proto.push_str("    match code {\n");
    proto.push_str("        EXCL_PERMISSION => \"permission\",\n");
    proto.push_str("        EXCL_OWN_CACHE => \"own_cache\",\n");
    proto.push_str("        EXCL_SNAPSHOT => \"snapshot\",\n");
    proto.push_str("        EXCL_MOUNT_BOUNDARY => \"mount_boundary\",\n");
    proto.push_str("        EXCL_UNSUPPORTED => \"unsupported\",\n");
    proto.push_str("        _ => \"unknown\",\n");
    proto.push_str("    }\n");
    proto.push_str("}\n");
    proto.push_str("pub fn exclusion_str_to_code(kind: &str) -> u8 {\n");
    proto.push_str("    match kind {\n");
    proto.push_str("        \"permission\" => EXCL_PERMISSION,\n");
    proto.push_str("        \"own_cache\" => EXCL_OWN_CACHE,\n");
    proto.push_str("        \"snapshot\" => EXCL_SNAPSHOT,\n");
    proto.push_str("        _ => EXCL_NONE,\n");
    proto.push_str("    }\n");
    proto.push_str("}\n");
    proto.push_str("pub fn write_scan_exclusion(buf: &mut Vec<u8>, f: ScanFrame) {\n");
    proto.push_str("    if let ScanFrame::Exclusion { code, .. } = f {\n");
    proto.push_str("        buf.push(code);\n");
    proto.push_str("    }\n");
    proto.push_str("}\n");
    f.write("crates/hyperdrive-linux/src/broker_proto.rs", &proto);

    // A 30-match non-const file (spaced > 3 lines apart so contiguous-const unclip does not add +5)
    // to verify the single-file 25-match ceiling when `m > 25`.
    let mut thirty = String::new();
    for i in 1..=30 {
        thirty.push_str(&format!(
            "fn caller_{i:02}() {{ OVER_CAP_CALL({i}); }}\n// spacer a\n// spacer b\n// spacer c\n// spacer d\n"
        ));
    }
    f.write("crates/hyperdrive-linux/src/thirty_consts.rs", &thirty);

    // 2. Small-set (`<= 6` files, `m <= 24`) multi-branch fixture (`T23` 4-branch query:
    //    `EXCL_PERMISSION|exclusion_code_to_str|exclusion_str_to_code|is_encrypted`).
    f.write(
        "crates/hyperdrive-ext4/src/ondisk.rs",
        "pub const EXT4_SUPER_MAGIC: u16 = 0xEF53;\npub const EXT4_ENCRYPT_FL: u32 = 0x0800;\npub const EXT4_XATTR_INDEX_POSIX_ACL_ACCESS: u8 = 2;\npub fn is_encrypted(flags: u32) -> bool {\n    (flags & EXT4_ENCRYPT_FL) != 0\n}\n",
    );

    // 3. 10-branch `T21` hub fixture (`m > 24` globally so Pass 2 unclip is off, proving Pass 1
    //    same-file missing-branch promotion works up to `(3 + num_branches).min(12)` even when
    //    another file also matched `authenticate_peer` and `dir_inode_permitted`!).
    let mut ext4_broker = String::new();
    ext4_broker.push_str("use hyperdrive_linux::{BackendKind, EXCL_PERMISSION};\n");
    for i in 0..20 {
        ext4_broker.push_str(&format!(
            "const FILEID_INO32_SLOT_{i:02}: u32 = {i}; // noisy top-of-file branch\n"
        ));
    }
    ext4_broker.push_str("pub const DEFAULT_EXT4_BROKER_SOCKET: &str = \"/run/hd-ext4.sock\";\n");
    ext4_broker.push_str("fn check_enc(f: u32) -> bool { is_encrypted(f) }\n");
    ext4_broker.push_str("fn authenticate_peer(uid: u32) -> Result<(), &'static str> {\n");
    ext4_broker.push_str("    if uid == 0 { Ok(()) } else { Err(\"denied\") }\n");
    ext4_broker.push_str("}\n");
    ext4_broker.push_str("pub fn dir_inode_permitted(mode: u16, uid: u32) -> bool {\n");
    ext4_broker.push_str("    uid == 0 || (mode & 0o005) == 0o005\n");
    ext4_broker.push_str("}\n");
    f.write("apps/hyperdrive-ext4d/src/broker.rs", &ext4_broker);

    f.write(
        "apps/hyperdrive-btrfsd/src/broker.rs",
        "pub const FILEID_BTRFS_WITH_PARENT: i32 = 0x4d;\nfn authenticate_peer(uid: u32) -> bool { uid == 0 }\npub fn dir_inode_permitted(mode: u16) -> bool { mode != 0 }\n",
    );
    f.write(
        "crates/hyperdrive-linux/src/lib.rs",
        "pub enum BackendKind { Ext4, Btrfs }\nimpl BackendKind {\n    pub fn as_str(&self) -> &'static str { \"ext4\" }\n}\n",
    );

    // 4. Secret file + Cargo.toml + single-branch noisy directory corpus (`0 B` invariance check).
    f.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/*\", \"apps/*\"]\n[workspace.package]\nedition = \"2024\"\n",
    );
    f.write(
        ".env",
        "SECRET_TOKEN=EXCL_PERMISSION_SUPER_SECRET_DO_NOT_LEAK\n",
    );
    for i in 0..10 {
        f.write(
            &format!("crates/noisy/n_{i:02}.rs"),
            "pub fn a() { SINGLE_NOISY_SYM(); }\npub fn b() { SINGLE_NOISY_SYM(); }\npub fn c() { SINGLE_NOISY_SYM(); }\npub fn d() { SINGLE_NOISY_SYM(); }\npub fn e() { SINGLE_NOISY_SYM(); }\n",
        );
    }
}

fn verify_all_w29_contracts(sock: &Path, f: &Fixture, label: &str) {
    let proto_file = f.path("crates/hyperdrive-linux/src/broker_proto.rs");
    let thirty_file = f.path("crates/hyperdrive-linux/src/thirty_consts.rs");
    let crates_dir = f.path("crates");
    let apps_dir = f.path("apps");

    // 1A. Single-file `per_file = 25` revival on single-branch query (`15` EXCL_ lines <= 25).
    let out = hyp_json(sock, &["g", "EXCL_", &proto_file]);
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    let total_m = v["m"].as_u64().unwrap();
    assert_eq!(total_m, 15, "{label}: {v}");
    let row = find_file_row(&v, "broker_proto.rs");
    let shown = count_match_lines(row[2].as_array().unwrap());
    assert_eq!(
        shown as u64, total_m,
        "{label}: expected all {total_m} single-file matches without per_file=3 clip: {v}"
    );
    assert_eq!(v["exact"], true, "{label}: {v}");
    let cert = v["cert"].as_str().unwrap_or("");
    assert!(
        !cert.contains("per_file"),
        "{label}: unexpected per_file cap on 15-match single file: {cert}"
    );

    // 1B. Single-file `per_file = 25` revival on multi-branch query (`claude_hyp_T23 #5`, 17 hits).
    let out = hyp_json(
        sock,
        &[
            "g",
            "fn write_scan_exclusion|ScanFrame::Exclusion|EXCL_",
            &proto_file,
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr(&out));
    let v = json_reply(&out);
    assert_eq!(v["m"], 17, "{label}: {v}");
    let row = find_file_row(&v, "broker_proto.rs");
    assert_eq!(
        count_match_lines(row[2].as_array().unwrap()),
        17,
        "{label}: {v}"
    );
    assert_eq!(v["exact"], true, "{label}: {v}");

    // 1C. Single-file `> 25` matches caps at `25`, while explicit `-m 3` caps at `3`.
    let out = hyp_json(sock, &["g", "OVER_CAP_CALL", &thirty_file]);
    let v = json_reply(&out);
    assert_eq!(v["m"], 30, "{label}: {v}");
    let row = find_file_row(&v, "thirty_consts.rs");
    assert_eq!(
        count_match_lines(row[2].as_array().unwrap()),
        25,
        "{label}: {v}"
    );
    assert!(
        v["cert"].as_str().unwrap_or("").contains("per_file"),
        "{label}: expected per_file cap at 25/30: {v}"
    );

    let out_m3 = hyp_json(sock, &["g", "-m", "3", "EXCL_", &proto_file]);
    let v_m3 = json_reply(&out_m3);
    let row_m3 = find_file_row(&v_m3, "broker_proto.rs");
    assert_eq!(
        count_match_lines(row_m3[2].as_array().unwrap()),
        3,
        "{label}: explicit -m 3 must stay at 3: {v_m3}"
    );

    // 2. 10-branch `T21` query (`MAX_BRANCHES = 16`, `m > 24` globally) promotes buried hub-file
    //    branches (`DEFAULT_EXT4_BROKER_SOCKET`, `authenticate_peer`, `dir_inode_permitted`) inside
    //    `apps/hyperdrive-ext4d/src/broker.rs` even though `FILEID_INO32_` has 20 hits above them
    //    and `authenticate_peer` / `dir_inode_permitted` also matched in `btrfsd/src/broker.rs`!
    let t21_pat = "fn as_str|BackendKind|EXT4_SUPER_MAGIC|EXT4_ENCRYPT_FL|EXT4_XATTR_INDEX_POSIX_ACL_ACCESS|dir_inode_permitted|DEFAULT_EXT4_BROKER_SOCKET|authenticate_peer|FILEID_INO32_|FILEID_BTRFS_";
    let out_toon = hyp_toon(sock, &f.0, &["g", t21_pat, "crates", "apps"]);
    assert_eq!(
        out_toon.status.code(),
        Some(0),
        "{label}: {}",
        stderr(&out_toon)
    );
    let toon_text = stdout(&out_toon);

    // Check structured JSON on single root too so we can inspect `ext4d/src/broker.rs` lines directly.
    let out_t21 = hyp_json(sock, &["g", t21_pat, &f.path("")]);
    assert_eq!(
        out_t21.status.code(),
        Some(0),
        "{label}: {}",
        stderr(&out_t21)
    );
    let v_t21 = json_reply(&out_t21);
    assert!(v_t21["m"].as_u64().unwrap() > 24, "{label}: {v_t21}");
    assert!(
        v_t21.get("unmatched_branches").is_none(),
        "{label}: all 10 branches exist in fixture: {v_t21}"
    );
    let ext4_row = find_file_row(&v_t21, "hyperdrive-ext4d/src/broker.rs");
    let ext4_blob = serde_json::to_string(&ext4_row[2]).unwrap();
    for needle in [
        "DEFAULT_EXT4_BROKER_SOCKET",
        "fn authenticate_peer",
        "pub fn dir_inode_permitted",
        "FILEID_INO32_",
        "BackendKind",
    ] {
        assert!(
            ext4_blob.contains(needle),
            "{label}: missing `{needle}` in ext4d/src/broker.rs hub lines:\n{ext4_blob}"
        );
        assert!(
            toon_text.contains(needle),
            "{label}: missing `{needle}` in multi-scope TOON output:\n{toon_text}"
        );
    }

    // 3. Small-set (`<= 6` files, `m <= 24`) multi-branch unclip (`T23` 4-branch query across
    //    `crates` and `apps`: `broker_proto.rs` has 5 hits, `ondisk.rs` 1, `ext4d/broker.rs` 2 = 8 <= 24).
    let t23_pat = "EXCL_PERMISSION|exclusion_code_to_str|exclusion_str_to_code|is_encrypted";
    let out_t23 = hyp_json(sock, &["g", t23_pat, &f.path("")]);
    assert_eq!(
        out_t23.status.code(),
        Some(0),
        "{label}: {}",
        stderr(&out_t23)
    );
    let v_t23 = json_reply(&out_t23);
    assert_eq!(v_t23["m"], 8, "{label}: {v_t23}");
    let proto_row = find_file_row(&v_t23, "broker_proto.rs");
    assert_eq!(
        count_match_lines(proto_row[2].as_array().unwrap()),
        5,
        "{label}: expected all 5/5 matches unclipped in small-set multi-branch reply: {v_t23}"
    );
    assert!(
        !v_t23["cert"].as_str().unwrap_or("").contains("per_file"),
        "{label}: small-set unclip should clear per_file cap when <= 8 hits/file: {v_t23}"
    );

    let out_t23_ms = hyp_toon(sock, &f.0, &["g", t23_pat, &crates_dir, &apps_dir]);
    let t23_ms_text = stdout(&out_t23_ms);
    assert!(
        t23_ms_text.contains("pub fn exclusion_code_to_str")
            && t23_ms_text.contains("pub fn exclusion_str_to_code")
            && t23_ms_text.contains("pub fn is_encrypted")
            && !t23_ms_text.contains("caps=per_file"),
        "{label}: multi-scope T23 should show all defs without caps=per_file:\n{t23_ms_text}"
    );

    // 4A. Secret redaction stays airtight under `-.` multi-branch search.
    let out_sec = hyp_json(sock, &["g", "-.", t23_pat, &f.path("")]);
    let raw_sec = stdout(&out_sec);
    assert!(
        !raw_sec.contains("SUPER_SECRET_DO_NOT_LEAK") && raw_sec.contains("<redacted-secret-file>"),
        "{label}: secret redaction failed:\n{raw_sec}"
    );

    // 4B. Single-branch directory search keeps `per_file = 3` (`0 B` single-branch invariance).
    let out_single = hyp_json(sock, &["g", "SINGLE_NOISY_SYM", &crates_dir]);
    let v_single = json_reply(&out_single);
    assert_eq!(v_single["total_matching_files"], 10, "{label}: {v_single}");
    for row in v_single["f"].as_array().unwrap() {
        assert_eq!(
            count_match_lines(row[2].as_array().unwrap()),
            3,
            "{label}: single-branch directory search must remain capped at 3: {v_single}"
        );
    }

    // 5. Multi-path graceful skip (`grok_hyp_T23` `rustfmt.toml .rustfmt.toml Cargo.toml`):
    //    skips missing paths with `# warn_missing:` when >= 1 path exists, and still exits `rc=2`
    //    when ALL paths are missing.
    let out_mp = hyp_toon(
        sock,
        &f.0,
        &[
            "g",
            "max_width|edition",
            "rustfmt.toml",
            ".rustfmt.toml",
            "Cargo.toml",
        ],
    );
    assert_eq!(
        out_mp.status.code(),
        Some(0),
        "{label}: mixed missing/existing multi-path grep should succeed: {}",
        stderr(&out_mp)
    );
    let mp_txt = stdout(&out_mp);
    assert!(
        mp_txt.contains("# warn_missing:") && mp_txt.contains("edition = \"2024\""),
        "{label}: expected # warn_missing and Cargo.toml match:\n{mp_txt}"
    );

    let out_all_miss = hyp_toon(
        sock,
        &f.0,
        &["g", "max_width|edition", "rustfmt.toml", ".rustfmt.toml"],
    );
    assert_eq!(
        out_all_miss.status.code(),
        Some(2),
        "{label}: all-missing multi-path grep must still exit rc=2: {}",
        stdout(&out_all_miss)
    );
}

#[test]
fn tier0_w29_single_file_and_hub_branch_promotion() {
    let f = Fixture::new("t0");
    populate_w29_repo(&f);
    let dead_sock = f.0.join("no-helper/hyperdrive.sock");
    verify_all_w29_contracts(&dead_sock, &f, "tier0");
}

#[test]
fn live_helper_w29_single_file_and_hub_branch_promotion() {
    if helper_binary().is_none() {
        eprintln!("skipping live helper W29 check: hyperdrive-helper binary not built");
        return;
    }
    let f = Fixture::new("helper");
    populate_w29_repo(&f);
    let runtime = Fixture::new("rt");
    let sock_dir = runtime.0.join("sock");
    let cache_dir = runtime.0.join("cache");
    let (_daemon, sock) = spawn_helper(&sock_dir, &cache_dir, &f.0).expect("spawn live helper");
    verify_all_w29_contracts(&sock, &f, "live-helper");
}
