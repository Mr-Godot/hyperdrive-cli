//! End-to-end `hyp setup`: a temp HOME, all 27 agents, every written config parses as JSON,
//! TOML or YAML, and a second run reports `already_configured` and leaves every byte alone.
#![cfg(unix)]

use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct TempHome(PathBuf);

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_home(tag: &str) -> TempHome {
    let dir = std::env::temp_dir().join(format!(
        "hd-setup-cli-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    TempHome(fs::canonicalize(&dir).unwrap())
}

/// Runs `hyp setup ...` with HOME and every agent env override pointed into `home`, and a PATH
/// with no agent binaries, so the real account is never touched.
fn setup(home: &Path, mcp: Option<&Path>, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.arg("setup").args(args).env_clear();
    cmd.env("HOME", home)
        .env("PATH", home.join("empty-bin"))
        .env("XDG_CONFIG_HOME", home.join(".config"));
    if let Some(mcp) = mcp {
        cmd.env("HYPERDRIVE_MCP", mcp);
    }
    cmd.output().expect("run hyp setup")
}

fn summary(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "exit {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("setup --json prints JSON")
}

fn snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                stack.push(path);
            } else if kind.is_file() {
                files.insert(path.clone(), fs::read(&path).unwrap());
            }
        }
    }
    files
}

#[test]
fn dry_run_reports_all_27_agents_and_writes_nothing() {
    let home = temp_home("dry");
    let out = setup(&home.0, None, &["--agents", "--dry-run", "--json"]);
    let v = summary(&out);
    assert_eq!(v["dry_run"], true);
    assert_eq!(v["supported_agents_total"], 27);
    assert_eq!(v["results"].as_array().unwrap().len(), 27);
    assert!(snapshot(&home.0).is_empty(), "dry run wrote files");
    let out = setup(&home.0, None, &["--all", "--dry-run", "--json"]);
    let v = summary(&out);
    assert_eq!(v["configured_agents_count"], 27);
    assert!(snapshot(&home.0).is_empty(), "dry run wrote files");
}

#[test]
fn all_agents_write_valid_configs_and_second_run_is_idempotent() {
    let home = temp_home("all");
    let mcp = home.0.join("bin/hyperdrive-mcp");
    fs::create_dir_all(mcp.parent().unwrap()).unwrap();
    fs::write(&mcp, "#!/bin/sh\n").unwrap();
    let before_seed = snapshot(&home.0).len();

    let first = summary(&setup(
        &home.0,
        Some(&mcp),
        &["--agents", "--all", "--json"],
    ));
    let results = first["results"].as_array().unwrap();
    assert_eq!(results.len(), 27);
    assert_eq!(first["configured_agents_count"], 27);
    for r in results {
        assert_eq!(r["status"], "updated", "{r}");
    }
    let files = snapshot(&home.0);
    assert!(files.len() > before_seed + 20, "{} files", files.len());
    let (mut json_n, mut toml_n, mut yaml_n, mut ts_n, mut md_n) = (0, 0, 0, 0, 0);
    let mcp_text = mcp.to_string_lossy().into_owned();
    for (path, bytes) in &files {
        if path == &mcp {
            continue;
        }
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(
            text.contains(&mcp_text) || path.extension().is_some_and(|e| e == "ts" || e == "md"),
            "{}",
            path.display()
        );
        match path.extension().and_then(|e| e.to_str()) {
            Some("json") | Some("jsonc") => {
                serde_json::from_str::<Value>(&text)
                    .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                json_n += 1;
            }
            Some("toml") => {
                let doc: toml::Value =
                    toml::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                assert_eq!(
                    doc["mcp_servers"]["hyperdrive"]["command"].as_str(),
                    Some(mcp_text.as_str())
                );
                toml_n += 1;
            }
            Some("yaml") => {
                let doc: serde_yaml::Value = serde_yaml::from_str(&text)
                    .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                let section = if doc.get("extensions").is_some() {
                    &doc["extensions"]
                } else {
                    &doc["mcp_servers"]
                };
                assert!(section.get("hyperdrive").is_some(), "{}", path.display());
                yaml_n += 1;
            }
            Some("ts") => {
                assert!(text.contains("hyp_grep") && text.contains("hyp_find"));
                ts_n += 1;
            }
            Some("md") => {
                assert!(text.contains("<!-- hyp:start -->") && text.contains("hyp g 'A|B'"));
                md_n += 1;
            }
            other => panic!("unexpected file {} ({other:?})", path.display()),
        }
    }
    assert!(json_n >= 21, "json files: {json_n}");
    assert_eq!((toml_n, yaml_n, ts_n, md_n), (1, 2, 2, 1));

    let second = summary(&setup(&home.0, Some(&mcp), &["--all", "--json"]));
    for r in second["results"].as_array().unwrap() {
        assert_eq!(r["status"], "already_configured", "{r}");
    }
    assert_eq!(snapshot(&home.0), files, "second run changed bytes");

    // Detection only: with every agent configured above, each one is detected now.
    let third = summary(&setup(&home.0, Some(&mcp), &["--json"]));
    assert!(
        third["configured_agents_count"].as_u64().unwrap() >= 20,
        "{third}"
    );
    // One agent by slug.
    let one = summary(&setup(&home.0, Some(&mcp), &["--agent", "codex", "--json"]));
    let picked: Vec<&Value> = one["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["status"] != "skipped_not_installed")
        .collect();
    assert_eq!(picked.len(), 1);
    assert_eq!(picked[0]["agent"], "codex");
    let bad = setup(&home.0, Some(&mcp), &["--agent", "no-such-agent"]);
    assert!(!bad.status.success());
}
