//! End-to-end verification for Mr-Godot/hyperdrive#155:
//! Repeated positive `--glob` / `-g` flags (e.g. `--glob '*.py' --glob '*.rst'`) must OR-union
//! across both live `hyperdrive-helper` daemon (Tier 1/2) and `--no-daemon` (Tier 0) paths,
//! while negated `--glob '!tests/**'` / `--not-glob` flags continue to exclude matching paths.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("hd-w43-155-{tag}-{}-{ns}", std::process::id()));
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
        let base = std::env::temp_dir().join(format!(
            "hd-w43-155-h-{}-{}",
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
                && v["coverage"] == "complete"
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

fn run_hyp(
    repo: &Path,
    helper: Option<&LiveHelper>,
    args: &[&str],
) -> (Option<i32>, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyp"));
    cmd.current_dir(repo).args(args);
    if let Some(h) = helper {
        cmd.env_remove("HYPERDRIVE_TIER0")
            .env("HYPERDRIVE_SOCK", &h.sock)
            .env("HYPERDRIVE_CACHE_DIR", &h.cache_dir);
    } else {
        cmd.env("HYPERDRIVE_TIER0", "1");
    }
    let out = cmd.output().expect("run hyp");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn assert_repeated_globs_suite(repo: &Path, helper: Option<&LiveHelper>, mode: &str) {
    // 1. Exact #155 repro: repeated positive --glob '*.py' --glob '*.rst'
    let (rc, stdout, stderr) = run_hyp(
        repo,
        helper,
        &[
            "g",
            "-l",
            "SplineTransformer",
            "--glob",
            "*.py",
            "--glob",
            "*.rst",
        ],
    );
    assert_eq!(
        rc,
        Some(0),
        "{mode} #155 repro failed:\nstdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stdout.contains("sklearn/preprocessing/_splines.py"),
        "{mode}: {stdout}"
    );
    assert!(stdout.contains("docs/guide.rst"), "{mode}: {stdout}");
    assert!(stdout.contains("other/guide.rst"), "{mode}: {stdout}");
    assert!(stdout.contains("tests/test_splines.py"), "{mode}: {stdout}");
    assert!(!stdout.contains("README.md"), "{mode} leaked .md: {stdout}");
    assert!(
        !stdout.contains("notes.txt"),
        "{mode} leaked .txt: {stdout}"
    );

    // 2. Repeated positive globs + negated --glob '!tests/**'
    let (rc, stdout, stderr) = run_hyp(
        repo,
        helper,
        &[
            "g",
            "-l",
            "SplineTransformer",
            "--glob",
            "*.py",
            "--glob",
            "*.rst",
            "--glob",
            "!tests/**",
        ],
    );
    assert_eq!(
        rc,
        Some(0),
        "{mode} +!tests/** failed:\nstdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stdout.contains("sklearn/preprocessing/_splines.py"),
        "{mode}: {stdout}"
    );
    assert!(stdout.contains("docs/guide.rst"), "{mode}: {stdout}");
    assert!(stdout.contains("other/guide.rst"), "{mode}: {stdout}");
    assert!(
        !stdout.contains("tests/test_splines.py"),
        "{mode} leaked tests/: {stdout}"
    );
    assert!(
        !stdout.contains("tests/sub/test_deep.py"),
        "{mode} leaked nested tests/: {stdout}"
    );
    assert!(!stdout.contains("README.md"), "{mode} leaked .md: {stdout}");

    // 3. Mixed brace-expanded + path-anchored positive globs + negation
    let (rc, stdout, stderr) = run_hyp(
        repo,
        helper,
        &[
            "g",
            "-l",
            "SplineTransformer",
            "-g",
            "*.{py,pxd}",
            "-g",
            "docs/*.rst",
            "-g",
            "!tests/**",
        ],
    );
    assert_eq!(
        rc,
        Some(0),
        "{mode} mixed brace+path failed:\nstdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stdout.contains("sklearn/preprocessing/_splines.py"),
        "{mode}: {stdout}"
    );
    assert!(
        stdout.contains("sklearn/preprocessing/_fast.pxd"),
        "{mode}: {stdout}"
    );
    assert!(stdout.contains("docs/guide.rst"), "{mode}: {stdout}");
    assert!(
        !stdout.contains("other/guide.rst"),
        "{mode} docs/*.rst should not match other/guide.rst: {stdout}"
    );
    assert!(
        !stdout.contains("tests/test_splines.py"),
        "{mode} leaked tests/: {stdout}"
    );
    assert!(!stdout.contains("README.md"), "{mode} leaked .md: {stdout}");

    // 4. `hyp --files` parity for repeated positive -g + negated -g '!tests/**'
    let (rc, stdout, stderr) = run_hyp(
        repo,
        helper,
        &["--files", "-g", "*.py", "-g", "*.rst", "-g", "!tests/**"],
    );
    assert_eq!(
        rc,
        Some(0),
        "{mode} hyp --files failed:\nstdout={stdout}\nstderr={stderr}"
    );
    assert!(stdout.contains("_splines.py"), "{mode} files: {stdout}");
    assert!(stdout.contains("guide.rst"), "{mode} files: {stdout}");
    assert!(
        !stdout.contains("test_splines.py"),
        "{mode} files leaked tests/: {stdout}"
    );
    assert!(
        !stdout.contains("README.md"),
        "{mode} files leaked .md: {stdout}"
    );
}

#[test]
fn issue_155_repeated_positive_globs_union_across_tier0_and_live_daemon() {
    let repo = TempDir::new("repo");
    repo.write(
        "sklearn/preprocessing/_splines.py",
        "class SplineTransformer:\n    pass\n",
    );
    repo.write(
        "sklearn/preprocessing/_fast.pxd",
        "# Cython helper for SplineTransformer\n",
    );
    repo.write("docs/guide.rst", "SplineTransformer\n=================\n");
    repo.write(
        "other/guide.rst",
        "Mentioning SplineTransformer outside docs.\n",
    );
    repo.write(
        "tests/test_splines.py",
        "def test_spline():\n    return SplineTransformer()\n",
    );
    repo.write(
        "tests/sub/test_deep.py",
        "def test_nested():\n    return SplineTransformer()\n",
    );
    repo.write("README.md", "SplineTransformer overview.\n");
    repo.write("notes.txt", "SplineTransformer scratch.\n");

    // 1. --no-daemon (Tier 0) verification.
    let (rc_nd, stdout_nd, stderr_nd) = run_hyp(
        &repo.0,
        None,
        &[
            "g",
            "--no-daemon",
            "-l",
            "SplineTransformer",
            "--glob",
            "*.py",
            "--glob",
            "*.rst",
            "--glob",
            "!tests/**",
        ],
    );
    assert_eq!(
        rc_nd,
        Some(0),
        "--no-daemon failed:\n{stdout_nd}\n{stderr_nd}"
    );
    assert!(
        stdout_nd.contains("sklearn/preprocessing/_splines.py"),
        "{stdout_nd}"
    );
    assert!(stdout_nd.contains("docs/guide.rst"), "{stdout_nd}");
    assert!(!stdout_nd.contains("tests/test_splines.py"), "{stdout_nd}");
    assert!(!stdout_nd.contains("README.md"), "{stdout_nd}");
    assert_repeated_globs_suite(&repo.0, None, "tier0");

    // 2. Live helper daemon (Tier 1/2) verification.
    if let Some(helper) = LiveHelper::spawn(&repo.0) {
        assert_repeated_globs_suite(&repo.0, Some(&helper), "daemon");

        // 3. Direct wire `op: "grep"` with raw un-merged `"globs": ["*.py", "*.rst"]`
        // (matching MCP `hd_grep` and direct helper clients).
        #[cfg(unix)]
        {
            use std::io::{BufRead, BufReader, Write};
            use std::os::unix::net::UnixStream;
            let mut stream = UnixStream::connect(&helper.sock).expect("connect helper sock");
            let req = serde_json::json!({
                "id": 99,
                "op": "grep",
                "pattern": "SplineTransformer",
                "mode": "literal",
                "output": "files",
                "scope": repo.0.to_string_lossy(),
                "globs": ["*.py", "*.rst"],
                "not_globs": ["tests/**"],
            });
            writeln!(stream, "{req}").unwrap();
            stream.flush().unwrap();
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line).unwrap();
            let reply: Value = serde_json::from_str(&line).expect("parse helper reply");
            assert_eq!(reply["ok"], true, "raw op=grep reply: {reply}");
            let paths: Vec<&str> = reply["files"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|f| f["path"].as_str())
                .collect();
            assert!(
                paths.iter().any(|p| p.ends_with("_splines.py")),
                "raw op=grep missed .py: {paths:?}"
            );
            assert!(
                paths.iter().any(|p| p.ends_with("docs/guide.rst")),
                "raw op=grep missed .rst: {paths:?}"
            );
            assert!(
                !paths.iter().any(|p| p.contains("tests/")),
                "raw op=grep leaked tests/: {paths:?}"
            );
            assert!(
                !paths.iter().any(|p| p.ends_with("README.md")),
                "raw op=grep leaked README.md: {paths:?}"
            );
        }
    }
}
