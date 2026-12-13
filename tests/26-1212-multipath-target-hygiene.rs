//! `EXP-W27-1`: Multi-path ergonomics (`hyp g`, `hyp files`, `hyp recent`, `hyp sizes`,
//! `hyp slice`, compound `+`) and `CACHEDIR.TAG` / populated Cargo `target/` build-artifact
//! hygiene across Tier-0 and live `hyperdrive-helper` + `.hdtri`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("hd-w27-{tag}-{}-{id}", std::process::id(),));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let canon = fs::canonicalize(&dir).unwrap_or(dir);
        Self(canon)
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hyp_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hyp")
}

fn run_hyp_tier0(cwd: &Path, args: &[&str]) -> Output {
    Command::new(hyp_bin())
        .current_dir(cwd)
        .env("HYPERDRIVE_TIER0", "1")
        .env("CLAUDECODE", "1")
        .env_remove("HYP_AGENT_FORMAT")
        .env_remove("HYPERDRIVE_SOCK")
        .env_remove("HYPERDRIVE_SOCK_DIR")
        .args(args)
        .output()
        .expect("run hyp")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn seed_workspace(f: &Fixture) {
    f.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/ext4\", \"apps/cli\"]\n",
    );
    f.write(
        "crates/ext4/src/ondisk.rs",
        "#[derive(Debug, Clone)]\npub struct GroupDesc {\n    pub block_bitmap: u32,\n}\n\npub fn parse_group_desc(raw: &[u8]) -> GroupDesc {\n    GroupDesc { block_bitmap: raw.len() as u32 }\n}\n",
    );
    f.write(
        "crates/ext4/src/lib.rs",
        "pub mod ondisk;\n\n#[derive(Debug, Clone)]\npub struct Ext4Superblock {\n    pub inode_count: u32,\n}\n\npub fn mount_ext4(sb: &Ext4Superblock) -> u32 {\n    sb.inode_count\n}\n",
    );
    f.write(
        "apps/cli/src/main.rs",
        "pub fn main_entry() {\n    let _ = 42;\n}\n",
    );
    f.write("scripts/noop.txt", "plain notes without rust defs\n");

    // Standard Cargo `target/` with CACHEDIR.TAG + generated artifacts.
    f.write(
        "target/CACHEDIR.TAG",
        "Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n",
    );
    f.write("target/.rustc_info.json", "{\"rustc\":\"1.85.0\"}\n");
    f.write(
        "target/debug/build/ext4-abc/out/gen.rs",
        "pub struct GroupDesc { pub gen_sentinel: &'static str }\npub const GEN_SENTINEL: &str = \"TARGET_GEN_HIT\";\n",
    );
    f.write(
        "target/debug/deps/libext4.d",
        "libext4.rlib: crates/ext4/src/ondisk.rs GroupDesc Ext4Superblock\n",
    );

    // Custom CARGO_TARGET_DIR (`cargo_out/` — not named `target`!) marked only by `CACHEDIR.TAG`.
    f.write(
        "cargo_out/CACHEDIR.TAG",
        "Signature: 8a477f597d28d172789f06886806bc55\n# custom cargo target dir\n",
    );
    f.write(
        "cargo_out/debug/build/ext4-xyz/out/gen_custom.rs",
        "pub struct Ext4Superblock { pub custom_sentinel: &'static str }\npub const CUSTOM_SENTINEL: &str = \"CUSTOM_CACHEDIR_HIT\";\n",
    );
}

#[test]
fn multipath_grep_merges_alternations_eliminates_false_unmatched_and_preserves_count_sum() {
    let f = Fixture::new("mp-grep");
    seed_workspace(&f);

    // 1. Exact T22 transcript repro: alternation across two explicit files produces ONE unified
    // TOON header, ONE `# end`, ZERO `# sum`, and ZERO false `unmatched_branches`.
    let out = run_hyp_tier0(
        &f.0,
        &[
            "g",
            "struct GroupDesc|struct Ext4Superblock|derive",
            "crates/ext4/src/ondisk.rs",
            "crates/ext4/src/lib.rs",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let txt = stdout(&out);
    assert_eq!(
        txt.lines().filter(|l| l.starts_with("# base=")).count(),
        1,
        "{txt}"
    );
    assert_eq!(txt.lines().filter(|&l| l == "# end").count(), 1, "{txt}");
    assert!(!txt.contains("# sum"), "{txt}");
    assert!(
        !txt.contains("unmatched_branches"),
        "false unmatched_branches:\n{txt}"
    );
    assert!(txt.contains("ondisk.rs"), "{txt}");
    assert!(txt.contains("lib.rs"), "{txt}");
    assert!(txt.contains("struct GroupDesc"), "{txt}");
    assert!(txt.contains("struct Ext4Superblock"), "{txt}");

    // 2. Multi-directory grep including an empty dir (`scripts`) and overlapping nested dir
    // (`crates/ext4`) emits ONE unified block, ZERO empty `verified_zero` blocks, ZERO duplicates.
    let out_dirs = run_hyp_tier0(
        &f.0,
        &["g", "pub fn", "crates", "apps", "scripts", "crates/ext4"],
    );
    assert_eq!(out_dirs.status.code(), Some(0), "{}", stderr(&out_dirs));
    let txt_dirs = stdout(&out_dirs);
    assert_eq!(
        txt_dirs
            .lines()
            .filter(|l| l.starts_with("# base="))
            .count(),
        1,
        "{txt_dirs}"
    );
    assert!(!txt_dirs.contains("verified_zero"), "{txt_dirs}");
    assert!(!txt_dirs.contains("# sum"), "{txt_dirs}");
    assert_eq!(
        txt_dirs.matches("crates/ext4/src/ondisk.rs").count(),
        1,
        "overlapping scope duplicated file:\n{txt_dirs}"
    );
    assert!(txt_dirs.contains("apps/cli/src/main.rs"), "{txt_dirs}");

    // 3. Repeatable `-d PATH` flags merge identically to trailing paths.
    let out_mix = run_hyp_tier0(&f.0, &["g", "-d", "crates", "-d", "apps", "pub fn"]);
    assert_eq!(out_mix.status.code(), Some(0), "{}", stderr(&out_mix));
    let txt_mix = stdout(&out_mix);
    assert_eq!(
        txt_mix.lines().filter(|l| l.starts_with("# base=")).count(),
        1,
        "{txt_mix}"
    );
    assert!(txt_mix.contains("crates/ext4/src/ondisk.rs"), "{txt_mix}");
    assert!(txt_mix.contains("apps/cli/src/main.rs"), "{txt_mix}");

    // 4. Unified zero-hit across multiple scopes emits ONE single `verified_zero` block.
    let out_zero = run_hyp_tier0(&f.0, &["g", "NeverExistsTokenW27", "crates", "apps"]);
    assert_eq!(out_zero.status.code(), Some(1), "{}", stderr(&out_zero));
    let txt_zero = stdout(&out_zero);
    assert_eq!(
        txt_zero
            .lines()
            .filter(|l| l.starts_with("# base="))
            .count(),
        1,
        "{txt_zero}"
    );
    assert!(txt_zero.contains("verified_zero"), "{txt_zero}");
    assert!(!txt_zero.contains("# sum"), "{txt_zero}");

    // 5. Backward compatibility: `-c` (`Output::Count`) across multiple scopes keeps `# sum`.
    let out_cnt = run_hyp_tier0(&f.0, &["g", "-c", "pub fn", "crates", "apps"]);
    assert_eq!(out_cnt.status.code(), Some(0), "{}", stderr(&out_cnt));
    let txt_cnt = stdout(&out_cnt);
    assert!(txt_cnt.contains("# sum m=3 files=3"), "{txt_cnt}");
}

#[test]
fn files_recent_sizes_slice_and_compound_support_multiple_paths_and_cachedir_hygiene() {
    let f = Fixture::new("mp-files");
    seed_workspace(&f);

    // 1. `hyp files crates apps`: unified deduplicated file list, zero `target/` or `cargo_out/`.
    let out = run_hyp_tier0(&f.0, &["files", "crates", "apps"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let txt = stdout(&out);
    assert_eq!(
        txt.lines().filter(|l| l.starts_with("# base=")).count(),
        1,
        "{txt}"
    );
    assert!(txt.contains("crates/ext4/src/ondisk.rs"), "{txt}");
    assert!(txt.contains("crates/ext4/src/lib.rs"), "{txt}");
    assert!(txt.contains("apps/cli/src/main.rs"), "{txt}");
    assert!(!txt.contains("target/"), "{txt}");
    assert!(!txt.contains("cargo_out/"), "{txt}");

    // 2. `hyp files` at repo root excludes both `target/` and `cargo_out/` (`CACHEDIR.TAG`).
    let out_root = run_hyp_tier0(&f.0, &["files", "-e", "rs"]);
    assert_eq!(out_root.status.code(), Some(0), "{}", stderr(&out_root));
    let txt_root = stdout(&out_root);
    assert!(txt_root.contains("crates/ext4/src/ondisk.rs"), "{txt_root}");
    assert!(txt_root.contains("apps/cli/src/main.rs"), "{txt_root}");
    assert!(!txt_root.contains("gen.rs"), "target leaked:\n{txt_root}");
    assert!(
        !txt_root.contains("gen_custom.rs"),
        "CACHEDIR.TAG dir leaked:\n{txt_root}"
    );

    // 3. `hyp files ondisk crates apps` filters by query word across multiple scopes.
    let out_q = run_hyp_tier0(&f.0, &["files", "ondisk", "crates", "apps"]);
    assert_eq!(out_q.status.code(), Some(0), "{}", stderr(&out_q));
    let txt_q = stdout(&out_q);
    assert!(txt_q.contains("ondisk.rs"), "{txt_q}");
    assert!(!txt_q.contains("main.rs"), "{txt_q}");

    // 4. `hyp recent crates apps` merges both dirs cleanly.
    let out_rec = run_hyp_tier0(&f.0, &["recent", "--since", "1h", "crates", "apps"]);
    assert_eq!(out_rec.status.code(), Some(0), "{}", stderr(&out_rec));
    let txt_rec = stdout(&out_rec);
    assert!(txt_rec.contains("crates/ext4/src/ondisk.rs"), "{txt_rec}");
    assert!(txt_rec.contains("apps/cli/src/main.rs"), "{txt_rec}");

    // 5. `hyp sizes crates apps crates` deduplicates repeated dirs cleanly, AND `hyp sizes` on
    // regular files (`grok_hyp_T23` #25 repro) succeeds with exact bytes (`rc=0`).
    let out_sz = run_hyp_tier0(&f.0, &["sizes", "-s", "crates", "apps", "crates"]);
    assert_eq!(out_sz.status.code(), Some(0), "{}", stderr(&out_sz));
    let txt_sz = stdout(&out_sz);
    assert_eq!(txt_sz.matches("crates\t").count(), 1, "{txt_sz}");
    assert_eq!(txt_sz.matches("apps\t").count(), 1, "{txt_sz}");

    let out_sz_files = run_hyp_tier0(
        &f.0,
        &[
            "sizes",
            "crates/ext4/src/ondisk.rs",
            "crates/ext4/src/lib.rs",
        ],
    );
    assert_eq!(
        out_sz_files.status.code(),
        Some(0),
        "{}",
        stderr(&out_sz_files)
    );
    let txt_sz_files = stdout(&out_sz_files);
    assert!(txt_sz_files.contains("ondisk.rs\t"), "{txt_sz_files}");
    assert!(txt_sz_files.contains("lib.rs\t"), "{txt_sz_files}");
    assert!(txt_sz_files.contains("\t1\t0"), "{txt_sz_files}");

    // 6. Multi-target `hyp slice` works across multiple files & anchors in 1 call.
    let out_sl = run_hyp_tier0(
        &f.0,
        &[
            "slice",
            "crates/ext4/src/ondisk.rs#GroupDesc",
            "crates/ext4/src/lib.rs#Ext4Superblock",
            "apps/cli/src/main.rs:1-3",
        ],
    );
    assert_eq!(out_sl.status.code(), Some(0), "{}", stderr(&out_sl));
    let txt_sl = stdout(&out_sl);
    assert!(txt_sl.contains("pub struct GroupDesc"), "{txt_sl}");
    assert!(txt_sl.contains("pub struct Ext4Superblock"), "{txt_sl}");
    assert!(txt_sl.contains("pub fn main_entry"), "{txt_sl}");

    // 7. Compound pipeline `hyp files -e rs crates apps + g "GroupDesc|Ext4Superblock" crates apps`.
    let out_cmp = run_hyp_tier0(
        &f.0,
        &[
            "files",
            "-e",
            "rs",
            "crates",
            "apps",
            "+",
            "g",
            "GroupDesc|Ext4Superblock",
            "crates",
            "apps",
        ],
    );
    assert_eq!(out_cmp.status.code(), Some(0), "{}", stderr(&out_cmp));
    let txt_cmp = stdout(&out_cmp);
    assert!(txt_cmp.starts_with("# base="), "{txt_cmp}");
    assert!(txt_cmp.contains("## 2/2 g"), "{txt_cmp}");
    assert!(txt_cmp.contains("crates/ext4/src/ondisk.rs"), "{txt_cmp}");
    assert!(txt_cmp.contains("struct Ext4Superblock"), "{txt_cmp}");
    assert!(!txt_cmp.contains("# sum"), "{txt_cmp}");
}

#[test]
fn tier0_cachedir_tag_excludes_by_default_and_allows_explicit_target_scope() {
    let f = Fixture::new("t0-cachedir");
    seed_workspace(&f);

    // Default `hyp g` excludes both `target/` and `cargo_out/` (`CACHEDIR.TAG`).
    let out_def = run_hyp_tier0(&f.0, &["g", "SENTINEL"]);
    assert_eq!(out_def.status.code(), Some(1), "{}", stderr(&out_def));
    let txt_def = stdout(&out_def);
    assert!(txt_def.contains("m=0"), "{txt_def}");
    assert!(txt_def.contains("artifacts=out(+2)"), "{txt_def}");

    // Explicit `target/debug/build` scope returns hits.
    let out_tgt = run_hyp_tier0(&f.0, &["g", "GEN_SENTINEL", "target/debug/build"]);
    assert_eq!(out_tgt.status.code(), Some(0), "{}", stderr(&out_tgt));
    assert!(stdout(&out_tgt).contains("TARGET_GEN_HIT"));

    // Explicit `cargo_out` (CACHEDIR.TAG dir) scope returns hits.
    let out_custom = run_hyp_tier0(&f.0, &["g", "CUSTOM_SENTINEL", "cargo_out"]);
    assert_eq!(out_custom.status.code(), Some(0), "{}", stderr(&out_custom));
    assert!(stdout(&out_custom).contains("CUSTOM_CACHEDIR_HIT"));

    // `--include-artifacts` returns both.
    let out_inc = run_hyp_tier0(&f.0, &["g", "--include-artifacts", "SENTINEL"]);
    assert_eq!(out_inc.status.code(), Some(0), "{}", stderr(&out_inc));
    let txt_inc = stdout(&out_inc);
    assert!(txt_inc.contains("TARGET_GEN_HIT"), "{txt_inc}");
    assert!(txt_inc.contains("CUSTOM_CACHEDIR_HIT"), "{txt_inc}");
}

#[cfg(unix)]
#[test]
fn live_helper_hdtri_excludes_cachedir_tag_allows_explicit_scope_and_survives_target_churn() {
    use serde_json::Value;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::process::{Child, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    struct HelperChild(Child);
    impl Drop for HelperChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn helper_req(sock: &Path, ask: &str) -> Option<Value> {
        let mut s = UnixStream::connect(sock).ok()?;
        let _ = s.set_read_timeout(Some(Duration::from_secs(20)));
        writeln!(s, "{ask}").ok()?;
        let mut line = String::new();
        BufReader::new(s).read_line(&mut line).ok()?;
        serde_json::from_str(&line).ok()
    }

    let helper = Path::new(hyp_bin())
        .parent()
        .unwrap()
        .join("hyperdrive-helper");
    if !helper.is_file() {
        eprintln!("skipped: hyperdrive-helper not built (standalone hd build)");
        return;
    }

    let f = Fixture::new("live");
    let repo = f.0.join("repo");
    let sock_dir = f.0.join("sock");
    let cache_dir = f.0.join("cache");
    fs::create_dir_all(&repo).unwrap();
    let repo_seed = Fixture(repo.clone());
    seed_workspace(&repo_seed);
    std::mem::forget(repo_seed);

    let _child = HelperChild(
        Command::new(&helper)
            .args([
                "serve",
                "--root",
                repo.to_str().unwrap(),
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
    loop {
        if let Some(v) = helper_req(&sock, "{\"id\":1,\"op\":\"info\"}")
            && v["ok"] == true
            && v["coverage"] == "complete"
        {
            break;
        }
        assert!(Instant::now() < deadline, "helper did not become ready");
        thread::sleep(Duration::from_millis(20));
    }

    // Build `.hdtri` and verify it excludes both `target/` and `cargo_out/` (`CACHEDIR.TAG`).
    let tri = helper_req(
        &sock,
        "{\"id\":2,\"op\":\"grep_index\",\"action\":\"on\",\"wait\":true}",
    )
    .expect("enable trigram");
    assert_eq!(tri["ok"], true, "{tri}");
    assert_eq!(tri["status"], "ready", "{tri}");
    // Only 5 real non-artifact files: Cargo.toml, ondisk.rs, lib.rs, main.rs, noop.txt.
    assert_eq!(
        tri["doc_count"].as_u64(),
        Some(5),
        "target/ or cargo_out/ leaked into .hdtri:\n{tri}"
    );

    let run_live = |args: &[&str]| -> Output {
        Command::new(hyp_bin())
            .current_dir(&repo)
            .env("HYPERDRIVE_SOCK", &sock)
            .env("CLAUDECODE", "1")
            .env_remove("HYP_AGENT_FORMAT")
            .env_remove("HYPERDRIVE_TIER0")
            .args(args)
            .output()
            .expect("run live hyp")
    };

    // 1. Default `hyp g` returns 0 artifact hits (`exact`) while explicit scopes & `--include-artifacts`
    // return 100% of matches even with `.hdtri` active.
    let out_def = run_live(&["g", "SENTINEL"]);
    assert_eq!(out_def.status.code(), Some(1), "{}", stderr(&out_def));
    let txt_def = stdout(&out_def);
    assert!(txt_def.contains("m=0"), "{txt_def}");
    assert!(txt_def.contains("exact"), "{txt_def}");

    let out_tgt = run_live(&["g", "GEN_SENTINEL", "target/debug/build"]);
    assert_eq!(out_tgt.status.code(), Some(0), "{}", stderr(&out_tgt));
    assert!(stdout(&out_tgt).contains("TARGET_GEN_HIT"));

    let out_custom = run_live(&["g", "CUSTOM_SENTINEL", "cargo_out"]);
    assert_eq!(out_custom.status.code(), Some(0), "{}", stderr(&out_custom));
    assert!(stdout(&out_custom).contains("CUSTOM_CACHEDIR_HIT"));

    let out_inc = run_live(&["g", "--include-artifacts", "SENTINEL"]);
    assert_eq!(out_inc.status.code(), Some(0), "{}", stderr(&out_inc));
    let txt_inc = stdout(&out_inc);
    assert!(txt_inc.contains("TARGET_GEN_HIT"), "{txt_inc}");
    assert!(txt_inc.contains("CUSTOM_CACHEDIR_HIT"), "{txt_inc}");

    // 2. Live multi-path `hyp g`, `hyp files`, `hyp brief`, and `hyp blast` have 0 artifact noise.
    let out_mp = run_live(&[
        "g",
        "struct GroupDesc|struct Ext4Superblock",
        "crates",
        "apps",
        "scripts",
    ]);
    assert_eq!(out_mp.status.code(), Some(0), "{}", stderr(&out_mp));
    let txt_mp = stdout(&out_mp);
    assert_eq!(
        txt_mp.lines().filter(|l| l.starts_with("# base=")).count(),
        1,
        "{txt_mp}"
    );
    assert!(!txt_mp.contains("unmatched_branches"), "{txt_mp}");
    assert!(!txt_mp.contains("target/"), "{txt_mp}");
    assert!(!txt_mp.contains("cargo_out/"), "{txt_mp}");

    let out_files = run_live(&["files", "-e", "rs", "."]);
    assert_eq!(out_files.status.code(), Some(0), "{}", stderr(&out_files));
    let txt_files = stdout(&out_files);
    assert!(
        txt_files.contains("crates/ext4/src/ondisk.rs"),
        "{txt_files}"
    );
    assert!(txt_files.contains("apps/cli/src/main.rs"), "{txt_files}");
    assert!(!txt_files.contains("gen.rs"), "{txt_files}");
    assert!(!txt_files.contains("gen_custom.rs"), "{txt_files}");

    let out_files_mp = run_live(&["files", "crates", "apps"]);
    assert_eq!(
        out_files_mp.status.code(),
        Some(0),
        "{}",
        stderr(&out_files_mp)
    );
    let txt_files_mp = stdout(&out_files_mp);
    assert!(
        txt_files_mp.contains("crates/ext4/src/ondisk.rs"),
        "{txt_files_mp}"
    );
    assert!(
        txt_files_mp.contains("apps/cli/src/main.rs"),
        "{txt_files_mp}"
    );

    let out_brief = run_live(&["brief", "GroupDesc Ext4Superblock"]);
    assert_eq!(out_brief.status.code(), Some(0), "{}", stderr(&out_brief));
    let txt_brief = stdout(&out_brief);
    assert!(!txt_brief.contains("target/"), "{txt_brief}");
    assert!(!txt_brief.contains("cargo_out/"), "{txt_brief}");

    let out_blast = run_live(&["blast", "GroupDesc"]);
    assert_eq!(out_blast.status.code(), Some(0), "{}", stderr(&out_blast));
    let txt_blast = stdout(&out_blast);
    assert!(!txt_blast.contains("target/"), "{txt_blast}");
    assert!(!txt_blast.contains("cargo_out/"), "{txt_blast}");

    // 3. Simulate `cargo build` churn inside `target/` and `cargo_out/`: `.hdtri` stays clean
    // (0 dirty docs, 0 spurious rebuilds).
    for i in 0..8 {
        fs::write(
            repo.join(format!("target/debug/deps/churn_{i}.d")),
            format!("churn_{i}: GroupDesc\n"),
        )
        .unwrap();
        fs::write(
            repo.join(format!("cargo_out/debug/churn_{i}.rs")),
            format!("pub const CHURN_{i}: u32 = {i};\n"),
        )
        .unwrap();
    }
    fs::rename(
        repo.join("target/debug/deps/churn_0.d"),
        repo.join("target/debug/deps/churn_0_renamed.d"),
    )
    .unwrap();
    thread::sleep(Duration::from_millis(350));

    let st = helper_req(
        &sock,
        "{\"id\":3,\"op\":\"grep_index\",\"action\":\"status\"}",
    )
    .expect("trigram status");
    assert_eq!(st["status"], "ready", "{st}");
    assert_eq!(
        st["dirty_docs"].as_u64(),
        Some(0),
        "artifact churn dirtied .hdtri:\n{st}"
    );
    assert_eq!(st["doc_count"].as_u64(), Some(5), "{st}");
}

#[test]
fn w27_grok_t23_anti_panic_rescues_file_read_blast_ranges_and_multi_context_enrich() {
    let f = Fixture::new("t23-rescue");
    let mut proto = String::new();
    for line in 1..=90 {
        proto.push_str(&format!("pub const PROTO_LINE_{line}: u32 = {line};\n"));
    }
    f.write("crates/hyperdrive-linux/src/broker_proto.rs", &proto);
    f.write(
        "apps/hyperdrive-ext4d/src/broker.rs",
        "pub enum BrokerMode {\n    Fast,\n    Full,\n}\n\nimpl BrokerMode {\n    pub fn as_str(&self) -> &'static str {\n        match self {\n            Self::Fast => \"fast\",\n            Self::Full => \"full\",\n        }\n    }\n}\n",
    );

    // 1. `HYP_RULES_BLOCK` removes ambiguous trailing `; FILE`.
    let rules_out = run_hyp_tier0(&f.0, &["setup", "--print-rules"]);
    assert_eq!(rules_out.status.code(), Some(0), "{}", stderr(&rules_out));
    let rules = stdout(&rules_out);
    assert!(rules.len() <= 296, "{rules}");
    assert!(!rules.contains("; FILE"), "{rules}");

    // 2. `#08`: `hyp FILE <path> 1 80`, `hyp file <basename> 1 10`, and `hyp read <path>` all
    // route cleanly to `slice` (`rc=0`).
    let out_file = run_hyp_tier0(
        &f.0,
        &[
            "FILE",
            "crates/hyperdrive-linux/src/broker_proto.rs",
            "1",
            "80",
        ],
    );
    assert_eq!(out_file.status.code(), Some(0), "{}", stderr(&out_file));
    let txt_file = stdout(&out_file);
    assert!(txt_file.contains("L1-L80"), "{txt_file}");
    assert!(txt_file.contains("PROTO_LINE_1"), "{txt_file}");
    assert!(txt_file.contains("PROTO_LINE_80"), "{txt_file}");

    let out_read = run_hyp_tier0(&f.0, &["read", "broker_proto.rs", "10", "20"]);
    assert_eq!(out_read.status.code(), Some(0), "{}", stderr(&out_read));
    let txt_read = stdout(&out_read);
    assert!(txt_read.contains("L10-L20"), "{txt_read}");
    assert!(txt_read.contains("PROTO_LINE_15"), "{txt_read}");

    // 3. `#10`: `hyp blast broker_proto.rs 25 70` (bare filename + start/end line numbers)
    // delegates cleanly to `slice` (`rc=0`) instead of exiting `rc=2`.
    let out_blast_slice = run_hyp_tier0(&f.0, &["blast", "broker_proto.rs", "25", "70"]);
    assert_eq!(
        out_blast_slice.status.code(),
        Some(0),
        "{}",
        stderr(&out_blast_slice)
    );
    let txt_bs = stdout(&out_blast_slice);
    assert!(txt_bs.contains("L25-L70"), "{txt_bs}");
    assert!(txt_bs.contains("PROTO_LINE_25"), "{txt_bs}");
    assert!(txt_bs.contains("PROTO_LINE_70"), "{txt_bs}");

    // 4. `#25`: `hyp sizes` on two regular files succeeds (`rc=0`).
    let out_sz = run_hyp_tier0(
        &f.0,
        &[
            "sizes",
            "crates/hyperdrive-linux/src/broker_proto.rs",
            "apps/hyperdrive-ext4d/src/broker.rs",
        ],
    );
    assert_eq!(out_sz.status.code(), Some(0), "{}", stderr(&out_sz));
    let txt_sz = stdout(&out_sz);
    assert!(txt_sz.contains("broker_proto.rs\t"), "{txt_sz}");
    assert!(txt_sz.contains("broker.rs\t"), "{txt_sz}");

    // 5. Multi-scope `hyp g` composes `EXP-W27-1` unified merge + `EXP-W27-2` `context_enrich`
    // (`impl BrokerMode` header + compact `match self` body attached on multi-path grep!).
    let out_composed = run_hyp_tier0(&f.0, &["g", "pub fn as_str", "crates", "apps"]);
    assert_eq!(
        out_composed.status.code(),
        Some(0),
        "{}",
        stderr(&out_composed)
    );
    let txt_comp = stdout(&out_composed);
    assert_eq!(
        txt_comp
            .lines()
            .filter(|l| l.starts_with("# base="))
            .count(),
        1,
        "{txt_comp}"
    );
    assert!(txt_comp.contains("impl BrokerMode"), "{txt_comp}");
    assert!(txt_comp.contains("Self::Fast => \"fast\""), "{txt_comp}");

    // 6. Compound `FILE ... + blast <file> 25 30` works end-to-end.
    let out_cmp = run_hyp_tier0(
        &f.0,
        &[
            "FILE",
            "crates/hyperdrive-linux/src/broker_proto.rs",
            "1",
            "5",
            "+",
            "blast",
            "broker_proto.rs",
            "25",
            "30",
        ],
    );
    assert_eq!(out_cmp.status.code(), Some(0), "{}", stderr(&out_cmp));
    let txt_cmp = stdout(&out_cmp);
    assert!(txt_cmp.contains("PROTO_LINE_1"), "{txt_cmp}");
    assert!(txt_cmp.contains("PROTO_LINE_30"), "{txt_cmp}");
}
