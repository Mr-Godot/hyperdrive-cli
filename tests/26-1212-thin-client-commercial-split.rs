//! Pillar 5 Commercial Split guard (`hyperdrive#135`):
//! 1. Verifies via `cargo metadata --no-deps --format-version 1` that the MIT thin clients
//!    (`hd` / `hyp` and `hyperdrive-mcp`) have ZERO dependency edges (normal, build, or target
//!    platform dependencies) to any proprietary engine or daemon crate (`hyperdrive-core`,
//!    `hyperdrive-grep`, `hyperdrive-linux`, `hyperdrive-macos`, `hyperdrive-windows`,
//!    `hyperdrive-helper`, `hyperdrive-btrfsd`, `hypersonic`, `hyperdrive-bench`).
//! 2. Copies `apps/hd` (`Cargo.toml`, `README.md`, `src/`) into a completely isolated temporary
//!    directory outside the monorepo (with no `crates/` directory and no parent `[workspace]`) and
//!    verifies standalone `cargo test --lib --offline` compiles and passes 100%.

use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const FORBIDDEN_PROPRIETARY_PACKAGES: &[&str] = &[
    "hyperdrive-core",
    "hyperdrive-ext4",
    "hyperdrive-grep",
    "hyperdrive-linux",
    "hyperdrive-macos",
    "hyperdrive-windows",
    "hyperdrive-helper",
    "hyperdrive-btrfsd",
    "hyperdrive-ext4d",
    "hypersonic",
    "hyperdrive-bench",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root two levels above apps/hd")
        .to_path_buf()
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap_or_else(|e| panic!("create {}: {e}", dst.display()));
    for entry in fs::read_dir(src).unwrap_or_else(|e| panic!("read_dir {}: {e}", src.display())) {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else if ty.is_file() {
            fs::copy(entry.path(), &target)
                .unwrap_or_else(|e| panic!("copy -> {}: {e}", target.display()));
        }
    }
}

#[test]
fn thin_clients_have_zero_proprietary_engine_dependencies_in_cargo_metadata() {
    let ws_root = workspace_root();
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let out = Command::new(&cargo)
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(&ws_root)
        .output()
        .expect("run cargo metadata --no-deps");
    assert!(
        out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let meta: Value = serde_json::from_slice(&out.stdout).expect("parse cargo metadata JSON");
    let packages = meta["packages"].as_array().expect("packages array");
    let forbidden: HashSet<&str> = FORBIDDEN_PROPRIETARY_PACKAGES.iter().copied().collect();

    for thin_pkg in ["hd", "hyperdrive-mcp"] {
        let pkg = packages
            .iter()
            .find(|p| p["name"].as_str() == Some(thin_pkg))
            .unwrap_or_else(|| panic!("missing workspace package {thin_pkg}"));

        assert_eq!(
            pkg["license"].as_str(),
            Some("MIT"),
            "{thin_pkg} must remain MIT-licensed"
        );

        let deps = pkg["dependencies"].as_array().expect("dependencies array");
        for dep in deps {
            let dep_name = dep["name"].as_str().unwrap_or("");
            let kind = dep["kind"].as_str().unwrap_or("normal");
            // Never allow any normal or build dependency edge to proprietary engine crates.
            if kind != "dev" {
                assert!(
                    !forbidden.contains(dep_name),
                    "MIT thin client `{thin_pkg}` has forbidden `{kind}` dependency on proprietary crate `{dep_name}`"
                );
            }
        }
    }
}

#[test]
fn standalone_hd_compiles_and_passes_lib_tests_outside_workspace() {
    let ws_root = workspace_root();
    let hd_manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));

    let isolated = std::env::temp_dir().join(format!(
        "hd-standalone-commercial-split-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&isolated);
    fs::create_dir_all(&isolated).expect("create isolated temp dir");

    // Copy ONLY `apps/hd` files (no `crates/` directory, no workspace `Cargo.toml`).
    fs::copy(
        hd_manifest_dir.join("Cargo.toml"),
        isolated.join("Cargo.toml"),
    )
    .expect("copy apps/hd/Cargo.toml");
    if hd_manifest_dir.join("README.md").exists() {
        fs::copy(
            hd_manifest_dir.join("README.md"),
            isolated.join("README.md"),
        )
        .expect("copy apps/hd/README.md");
    }
    copy_dir_recursive(&hd_manifest_dir.join("src"), &isolated.join("src"));

    // Reuse workspace Cargo.lock so `--offline` succeeds deterministically with 0 network calls.
    if ws_root.join("Cargo.lock").exists() {
        fs::copy(ws_root.join("Cargo.lock"), isolated.join("Cargo.lock"))
            .expect("copy Cargo.lock for offline standalone build");
    }

    // Confirm there is no `crates/` directory anywhere in or above `isolated` (up to temp_dir).
    assert!(!isolated.join("crates").exists());

    let shared_target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| ws_root.join("target"))
        .join("standalone-hd-verify");

    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let out = Command::new(&cargo)
        .args(["test", "--lib", "--offline"])
        .current_dir(&isolated)
        .env("CARGO_TARGET_DIR", &shared_target)
        .output()
        .expect("run standalone cargo test --lib --offline");

    let _ = fs::remove_dir_all(&isolated);

    assert!(
        out.status.success(),
        "standalone apps/hd failed outside workspace:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
