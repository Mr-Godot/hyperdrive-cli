//! Integration tests for interactive human TTY result and speed summary footer (`#500` / `#509`).
//!
//! Verifies:
//! 1. Interactive TTY (`is_tty = true`) emits the parenthesized summary footer on BOTH 0 results
//!    and > 0 results across `find`/`files`, `recent`, and `sizes`, with accurate units
//!    (`files searched`, `folders searched`, `entries searched`) and exact/unknown truncation.
//! 2. Piped stdout (`is_tty = false`) and all machine/agent/line-oriented modes (`-j`, `-a`,
//!    `--toon`, `--dmenu`, `-0`, `sizes -b`, plus `grep` non-TTY/machine modes) emit ZERO footer bytes.
//! 3. `GrepTtySummary` (in `format.rs`) is unit-tested in `apps/hd/src/format.rs` for trigram-pruned
//!    full `scope_files` accounting and exact/early-stop truncation so Lane A stays zero-overlap
//!    with Lane B (`grep.rs`).

use hd::{EvalFormat, eval_cli_query_with_tty};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hd-w40-tty-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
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

    fn s(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn strip_dim(line: &str) -> &str {
    line.strip_prefix("\x1b[2m")
        .and_then(|s| s.strip_suffix("\x1b[0m"))
        .unwrap_or(line)
}

fn run_tier0(dir: &Fixture, args: &[&str], is_tty: bool) -> (i32, String) {
    let mut client = None;
    let (code, bytes) = eval_cli_query_with_tty(
        "hyp",
        &argv(args),
        &dir.0,
        &mut client,
        None,
        EvalFormat::Human,
        is_tty,
    )
    .expect("eval_cli_query_with_tty");
    (code, String::from_utf8(bytes).expect("utf8"))
}

#[test]
fn find_recent_and_sizes_tier0_tty_vs_piped_and_machine_modes() {
    let f = Fixture::new("find-sizes");
    f.write("sub_a/alpha.rs", "pub fn a() {}\n");
    f.write("sub_a/beta.rs", "pub fn b() {}\n");
    f.write("sub_b/gamma.rs", "pub fn c() {}\n");
    f.write("sub_c/delta.rs", "pub fn d() {}\n");
    let root = f.s();

    // `hyp --files` sets kind=file -> `files searched`, exact truncation with `-l 2`.
    let (_, out_files_tty) = run_tier0(&f, &["--files", "-l", "2", &root], true);
    let last_files = strip_dim(out_files_tty.lines().last().unwrap());
    assert!(
        last_files.starts_with("(showing 2 of 4 results, ")
            && last_files.contains(" files searched, ")
            && (last_files.ends_with(" ms)") || last_files.ends_with(" s)")),
        "unexpected files TTY footer: {last_files:?}"
    );

    // `hyp --files` with `-t d` -> `folders searched`.
    let (_, out_dirs_tty) = run_tier0(&f, &["--files", "-t", "d", &root], true);
    let last_dirs = strip_dim(out_dirs_tty.lines().last().unwrap());
    assert!(
        last_dirs.starts_with("(3 results, ") && last_dirs.contains(" folders searched, "),
        "unexpected folders TTY footer: {last_dirs:?}"
    );

    // `hyp --files` with 0 matches on TTY still emits `(0 results, ...)`.
    let (_, out_zero_tty) = run_tier0(&f, &["--files", "NO_SUCH_FILE_999", &root], true);
    let line_zero = strip_dim(out_zero_tty.trim_end_matches('\n'));
    assert!(
        line_zero.starts_with("(0 results, ") && line_zero.contains(" files searched, "),
        "unexpected 0-hit files TTY footer: {line_zero:?}"
    );

    // Piped (`is_tty = false`) + machine flags on TTY emit ZERO footer bytes.
    let (_, out_files_piped) = run_tier0(&f, &["--files", &root], false);
    assert!(
        !out_files_piped.contains("searched,"),
        "{out_files_piped:?}"
    );
    assert_eq!(out_files_piped.lines().count(), 4);
    for args in [
        vec!["--files", "-j", root.as_str()],
        vec!["--files", "-a", root.as_str()],
        vec!["--files", "--toon", root.as_str()],
        vec!["--files", "--dmenu", root.as_str()],
        vec!["--files", "-0", root.as_str()],
    ] {
        let (_, out) = run_tier0(&f, &args, true);
        assert!(
            !out.contains("searched,") && !out.contains("\x1b[2m"),
            "find mode {args:?} leaked TTY footer: {out:?}"
        );
    }

    // `hyp sizes` on TTY: `1 result, 7 entries searched` (4 files + 3 subdirs).
    let (_, out_sizes_tty) = run_tier0(&f, &["sizes", &root], true);
    let last_sizes = strip_dim(out_sizes_tty.lines().last().unwrap());
    assert!(
        last_sizes.starts_with("(1 result, 7 entries searched, "),
        "unexpected sizes TTY footer: {last_sizes:?}"
    );
    // `hyp sizes -d 1 --top 1` on TTY: 1 parent + 1 of 3 subdirs -> `showing 2 of 4 results`.
    let (_, out_sizes_trunc) = run_tier0(&f, &["sizes", "-d", "1", "--top", "1", &root], true);
    let last_sizes_trunc = strip_dim(out_sizes_trunc.lines().last().unwrap());
    assert!(
        last_sizes_trunc.starts_with("(showing 2 of 4 results, 7 entries searched, "),
        "unexpected truncated sizes TTY footer: {last_sizes_trunc:?}"
    );
    // Piped `sizes` and `sizes -b` / `-j` / `-a` / `--toon` emit ZERO footer bytes.
    let (_, out_sizes_piped) = run_tier0(&f, &["sizes", &root], false);
    assert!(
        !out_sizes_piped.contains("searched,"),
        "{out_sizes_piped:?}"
    );
    for args in [
        vec!["sizes", "-b", root.as_str()],
        vec!["sizes", "-j", root.as_str()],
        vec!["sizes", "-a", root.as_str()],
        vec!["sizes", "--toon", root.as_str()],
    ] {
        let (_, out) = run_tier0(&f, &args, true);
        assert!(
            !out.contains("searched,") && !out.contains("\x1b[2m"),
            "sizes mode {args:?} leaked TTY footer: {out:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn mock_helper_tty_footers_cover_find_and_recent() {
    use std::io::BufReader;
    use std::os::unix::net::UnixListener;

    let f = Fixture::new("mock-helper");
    let sock = f.0.join("helper.sock");
    let listener = UnixListener::bind(&sock).unwrap();

    let srv = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut step = 0usize;
        while let Ok(Some((bin_op, req))) = hd::wire::mock_read_request(&mut reader) {
            let id = req["id"].as_u64().unwrap();
            let op = req["op"].as_str().unwrap_or("");
            let reply = if op == "hello" {
                json!({"id": id, "ok": true, "protocol": 2, "roots": ["/repo"]})
            } else {
                step += 1;
                match step {
                    // 1. Find: 0 results, 1,416,933 entries searched, 0.24 ms.
                    1 => json!({
                        "id": id, "ok": true, "took_us": 240, "root": "/repo",
                        "coverage": "complete", "total": 0, "total_is_lower_bound": false,
                        "truncated": false, "searched": 1_416_933u64, "hits": []
                    }),
                    // 2. Find: truncated unknown total (200 shown, more available).
                    2 => {
                        let hits: Vec<_> = (0..200)
                            .map(|i| json!({"path": format!("/repo/f_{i}.rs"), "kind": "file", "size": 10, "mtime": 1}))
                            .collect();
                        json!({
                            "id": id, "ok": true, "took_us": 310, "root": "/repo",
                            "coverage": "complete", "total": 200, "total_is_lower_bound": true,
                            "truncated": true, "searched": 1_416_933u64, "hits": hits
                        })
                    }
                    // 3. Recent: 1 result, 1,416,933 entries searched, 0.35 ms.
                    3 => json!({
                        "id": id, "ok": true, "took_us": 350, "root": "/repo",
                        "coverage": "complete", "since_unix": 100, "total": 1,
                        "total_is_lower_bound": false, "truncated": false,
                        "searched": 1_416_933u64,
                        "hits": [{"path": "/repo/fresh.rs", "kind": "file", "size": 42, "mtime": 200}],
                        "deleted": []
                    }),
                    // 4. Piped Recent (`is_tty = false`): zero footer bytes.
                    _ => json!({
                        "id": id, "ok": true, "took_us": 350, "root": "/repo",
                        "coverage": "complete", "since_unix": 100, "total": 1,
                        "total_is_lower_bound": false, "truncated": false,
                        "searched": 1_416_933u64,
                        "hits": [{"path": "/repo/fresh.rs", "kind": "file", "size": 42, "mtime": 200}],
                        "deleted": []
                    }),
                }
            };
            hd::wire::mock_write_reply(&mut writer, bin_op, &reply).unwrap();
        }
    });

    let mut client = Some(hd::client::HelperClient::connect_unix(&sock).unwrap());
    let root = f.s();

    // 1. Find 0 results.
    let (_, b1) = eval_cli_query_with_tty(
        "hyp",
        &argv(&["--no-wait", "nonexistent_name", "-d", &root]),
        &f.0,
        &mut client,
        None,
        EvalFormat::Human,
        true,
    )
    .unwrap();
    assert_eq!(
        strip_dim(String::from_utf8(b1).unwrap().trim_end_matches('\n')),
        "(0 results, 1,416,933 entries searched, 0.24 ms)"
    );

    // 2. Find truncated unknown total.
    let (_, b2) = eval_cli_query_with_tty(
        "hyp",
        &argv(&["--no-wait", "f_", "-d", &root]),
        &f.0,
        &mut client,
        None,
        EvalFormat::Human,
        true,
    )
    .unwrap();
    let s2 = String::from_utf8(b2).unwrap();
    assert_eq!(
        strip_dim(s2.lines().last().unwrap()),
        "(showing first 200 results, more available, 1,416,933 entries searched, 0.31 ms)"
    );

    // 3. Recent on TTY.
    let (_, b3) = eval_cli_query_with_tty(
        "hyp",
        &argv(&["recent", "--no-wait", &root]),
        &f.0,
        &mut client,
        None,
        EvalFormat::Human,
        true,
    )
    .unwrap();
    let s3 = String::from_utf8(b3).unwrap();
    assert_eq!(
        strip_dim(s3.lines().last().unwrap()),
        "(1 result, 1,416,933 entries searched, 0.35 ms)"
    );

    // 4. Recent piped (`is_tty = false`): zero footer bytes.
    let (_, b4) = eval_cli_query_with_tty(
        "hyp",
        &argv(&["recent", "--no-wait", &root]),
        &f.0,
        &mut client,
        None,
        EvalFormat::Human,
        false,
    )
    .unwrap();
    let s4 = String::from_utf8(b4).unwrap();
    assert!(
        !s4.contains("searched,") && !s4.contains("\x1b[2m"),
        "{s4:?}"
    );
    assert_eq!(s4.lines().count(), 1, "{s4:?}");

    drop(client);
    srv.join().unwrap();
}

#[test]
fn grep_tier0_tty_footer_emits_on_human_tty_only_and_stays_silent_on_piped_and_machine_modes() {
    let f = Fixture::new("grep-tty");
    f.write("src/alpha.rs", "pub fn alpha() { let needle = 1; }\n");
    f.write("src/beta.rs", "pub fn beta() { let needle = 2; }\n");
    f.write("src/gamma.rs", "pub fn gamma() { let other = 3; }\n");
    let root = f.s();

    // Interactive TTY with matches emits `(2 results, 3 files searched, <time>)`.
    let (code, out_tty) = run_tier0(&f, &["g", "--no-daemon", "needle", &root], true);
    assert_eq!(code, 0, "{out_tty:?}");
    let last = strip_dim(out_tty.lines().last().unwrap());
    assert!(
        last.starts_with("(2 results, 3 files searched, ")
            && (last.ends_with(" ms)") || last.ends_with(" s)")),
        "unexpected grep TTY footer: {last:?}"
    );

    // Interactive TTY with 0 matches still emits `(0 results, 3 files searched, <time>)`.
    let (code_z, out_zero) =
        run_tier0(&f, &["g", "--no-daemon", "NO_SUCH_NEEDLE_999", &root], true);
    assert_eq!(code_z, 1, "{out_zero:?}");
    let last_z = strip_dim(out_zero.trim_end_matches('\n'));
    assert!(
        last_z.starts_with("(0 results, 3 files searched, "),
        "unexpected 0-hit grep TTY footer: {last_z:?}"
    );

    // Piped stdout (`is_tty = false`) emits ZERO footer bytes.
    let (code_p, out_piped) = run_tier0(&f, &["g", "--no-daemon", "needle", &root], false);
    assert_eq!(code_p, 0);
    assert!(!out_piped.contains("files searched,"), "{out_piped:?}");
    assert!(!out_piped.contains("\x1b[2m"), "{out_piped:?}");
    assert_eq!(out_piped.lines().count(), 2, "{out_piped:?}");

    // Machine/agent/list/count/quiet modes on TTY emit ZERO footer bytes.
    for args in [
        vec!["g", "--no-daemon", "-j", "needle", root.as_str()],
        vec!["g", "--no-daemon", "-a", "needle", root.as_str()],
        vec!["g", "--no-daemon", "--toon", "needle", root.as_str()],
        vec!["g", "--no-daemon", "-q", "needle", root.as_str()],
        vec!["g", "--no-daemon", "-l", "needle", root.as_str()],
        vec!["g", "--no-daemon", "-L", "needle", root.as_str()],
        vec!["g", "--no-daemon", "-c", "needle", root.as_str()],
        vec!["g", "--no-daemon", "--vimgrep", "needle", root.as_str()],
    ] {
        let (_, out) = run_tier0(&f, &args, true);
        assert!(
            !out.contains("files searched,") && !out.contains("\x1b[2m"),
            "grep mode {args:?} leaked TTY footer: {out:?}"
        );
    }
}
