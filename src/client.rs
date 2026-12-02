#![cfg(unix)]

use serde_json::{Value, json};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ENDPOINT_VERSION: u64 = 1;
const ENDPOINT_MAX_BYTES: u64 = 4_096;
const ENDPOINT_FILE: &str = "hyperdrive-endpoint.json";
const ENDPOINT_LOCK: &str = "hyperdrive-endpoint.lock";

#[cfg(target_os = "linux")]
const START_HINT: &str = "  fix: systemctl --user enable --now hyperdrive-helper.socket";
#[cfg(not(target_os = "linux"))]
const START_HINT: &str = "  fix: start hyperdrive-helper (or the FastFinder app)";

pub struct HelperClient {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    next_id: u64,
}

impl HelperClient {
    pub fn connect_or_spawn() -> Result<Self, String> {
        if let Some(explicit) = env::var_os("HYPERDRIVE_SOCK").filter(|s| !s.is_empty()) {
            let sock = PathBuf::from(explicit);
            return Self::connect_path(&sock)
                .map_err(|e| {
                    format!(
                        "cannot connect to HYPERDRIVE_SOCK ({}): {e}\n  fix: unset HYPERDRIVE_SOCK, or point it at a running helper socket\n  run 'hd doctor' for details",
                        sock.display()
                    )
                });
        }

        let runtime_sock = default_runtime_socket();
        if let Ok(client) = Self::connect_path(&runtime_sock) {
            return Ok(client);
        }

        let cache_dir = default_cache_dir()?;
        if let Some(ep_sock) = read_published_socket(&cache_dir)
            && let Ok(client) = Self::connect_path(&ep_sock)
        {
            return Ok(client);
        }

        spawn_daemon_and_connect(&runtime_sock, &cache_dir)
    }

    pub fn connect_path(sock: &Path) -> io::Result<Self> {
        let stream = UnixStream::connect(sock)?;
        if !same_user_peer(&stream) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "helper socket belongs to another user",
            ));
        }
        stream.set_read_timeout(Some(Duration::from_secs(20)))?;
        stream.set_write_timeout(Some(Duration::from_secs(20)))?;
        let writer = stream.try_clone()?;
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, stream),
            writer,
            next_id: 1,
        })
    }

    pub fn request(&mut self, mut payload: Value) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        payload["id"] = id.into();

        let mut buf = serde_json::to_vec(&payload).map_err(|e| format!("encode error: {e}"))?;
        buf.push(b'\n');
        self.writer
            .write_all(&buf)
            .and_then(|()| self.writer.flush())
            .map_err(|e| format!("helper write failed: {e}"))?;

        let mut line = Vec::with_capacity(4096);
        let n = self
            .reader
            .read_until(b'\n', &mut line)
            .map_err(|e| format!("helper read failed: {e}"))?;
        if n == 0 {
            return Err("helper closed connection".into());
        }
        serde_json::from_slice(&line).map_err(|e| format!("malformed helper reply: {e}"))
    }

    /// Ensures the hidden complement index is leased and waits briefly if still building on first use.
    pub fn ensure_hidden_ready(&mut self, root: Option<&str>) -> Result<(), String> {
        let mut req = json!({"op": "hidden_index", "enabled": true});
        if let Some(r) = root {
            req["root"] = r.into();
        }
        let reply = self.request(req)?;
        if reply["ok"] != true {
            return Ok(());
        }
        if reply["hidden_coverage"] == "building" {
            let deadline = Instant::now() + Duration::from_millis(1500);
            while Instant::now() < deadline {
                thread::sleep(Duration::from_millis(15));
                let info = self.request(json!({"op": "info"}))?;
                let cov = if let Some(r) = root
                    && let Some(roots) = info["roots"].as_array()
                {
                    roots
                        .iter()
                        .find(|entry| entry["root"].as_str() == Some(r))
                        .and_then(|entry| entry["hidden_coverage"].as_str())
                        .unwrap_or("off")
                } else {
                    info["hidden_coverage"].as_str().unwrap_or("off")
                };
                if cov != "building" {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Sends a request and, if the helper just started (`coverage == "building"` and `"no base"`),
    /// polls briefly until the initial base is published.
    pub fn request_waiting_for_base(
        &mut self,
        payload: Value,
        wait_for_base: bool,
    ) -> Result<Value, String> {
        let mut reply = self.request(payload.clone())?;
        if !wait_for_base {
            return Ok(reply);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut delay = Duration::from_millis(10);
        while reply["ok"] == true
            && reply["coverage"] == "building"
            && reply["coverage_reason"] == "no base"
            && Instant::now() < deadline
        {
            thread::sleep(delay);
            delay = (delay * 2).min(Duration::from_millis(50));
            reply = self.request(payload.clone())?;
        }
        Ok(reply)
    }
}

pub fn default_runtime_socket() -> PathBuf {
    if let Some(xdg) = env::var_os("XDG_RUNTIME_DIR").filter(|s| !s.is_empty()) {
        PathBuf::from(xdg).join("hyperdrive/hyperdrive.sock")
    } else {
        let uid = unsafe { libc::geteuid() };
        PathBuf::from(format!("/tmp/hyperdrive-{uid}/hyperdrive.sock"))
    }
}

pub fn default_cache_dir() -> Result<PathBuf, String> {
    if let Some(xdg) = env::var_os("XDG_CACHE_HOME").filter(|s| !s.is_empty()) {
        return Ok(PathBuf::from(xdg).join("ca.talk2me.fastfinder/hyperdrive"));
    }
    let home = env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "HOME is not set".to_string())?;
    Ok(PathBuf::from(home).join(".cache/ca.talk2me.fastfinder/hyperdrive"))
}

fn pid_alive(pid: u32) -> bool {
    pid > 0 && unsafe { libc::kill(pid as libc::pid_t, 0) } == 0
}

fn read_published_socket(cache_dir: &Path) -> Option<PathBuf> {
    let ep_path = cache_dir.parent()?.join(ENDPOINT_FILE);
    let meta = fs::symlink_metadata(&ep_path).ok()?;
    if !meta.file_type().is_file() || meta.len() > ENDPOINT_MAX_BYTES {
        return None;
    }
    let bytes = fs::read(&ep_path).ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    if val["v"].as_u64() != Some(ENDPOINT_VERSION) {
        return None;
    }
    let helper_pid = u32::try_from(val["helper_pid"].as_u64()?).ok()?;
    if !pid_alive(helper_pid) {
        return None;
    }
    let endpoint = val["endpoint"].as_str()?;
    Some(PathBuf::from(endpoint))
}

fn acquire_endpoint_lock(cache_dir: &Path, timeout: Duration) -> Option<File> {
    let parent = cache_dir.parent()?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .ok()?;
    let lock_path = parent.join(ENDPOINT_LOCK);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)
        .ok()?;
    let deadline = Instant::now() + timeout;
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Some(file);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(15));
    }
}

fn write_shared_endpoint(
    cache_dir: &Path,
    helper_pid: u32,
    socket: &Path,
    root: &Path,
    rules: &Value,
) {
    let Some(parent) = cache_dir.parent() else {
        return;
    };
    let _ = fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent);
    let started_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let record = json!({
        "v": ENDPOINT_VERSION,
        "owner": "agent",
        "owner_pid": helper_pid,
        "helper_pid": helper_pid,
        "endpoint": socket.to_string_lossy(),
        "root": root.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "rules": rules,
        "started_unix": started_unix,
    });
    let ep_path = parent.join(ENDPOINT_FILE);
    let tmp_path = parent.join(format!("{ENDPOINT_FILE}.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp_path);
    let written = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)?;
        f.write_all(&serde_json::to_vec(&record)?)?;
        f.sync_all()?;
        fs::rename(&tmp_path, &ep_path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
}

fn find_helper_binary() -> Result<PathBuf, String> {
    if let Some(explicit) = env::var_os("HYPERDRIVE_HELPER").filter(|s| !s.is_empty()) {
        let path = PathBuf::from(explicit);
        if is_executable(&path) {
            return Ok(path);
        }
    }
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("hyperdrive-helper");
        if is_executable(&sibling) {
            return Ok(sibling);
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for entry in env::split_paths(&path_var) {
            let candidate = entry.join("hyperdrive-helper");
            if is_executable(&candidate) {
                return Ok(candidate);
            }
        }
    }
    for std_dir in ["/usr/local/bin", "/usr/bin"] {
        let candidate = Path::new(std_dir).join("hyperdrive-helper");
        if is_executable(&candidate) {
            return Ok(candidate);
        }
    }
    Err(format!(
        "hyperdrive-helper is not running and its binary was not found\n{START_HINT}\n   or: install hyperdrive-helper on PATH (or beside hd), or set HYPERDRIVE_HELPER\n  run 'hd doctor' for details"
    ))
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("cannot chmod {}: {e}", dir.display()))
}

fn spawn_daemon_and_connect(runtime_sock: &Path, cache_dir: &Path) -> Result<HelperClient, String> {
    let lock_guard = acquire_endpoint_lock(cache_dir, Duration::from_secs(3));

    if let Ok(client) = HelperClient::connect_path(runtime_sock) {
        return Ok(client);
    }
    if let Some(ep_sock) = read_published_socket(cache_dir)
        && let Ok(client) = HelperClient::connect_path(&ep_sock)
    {
        return Ok(client);
    }

    let sock_dir = runtime_sock
        .parent()
        .ok_or_else(|| format!("invalid socket path: {}", runtime_sock.display()))?;
    ensure_private_dir(sock_dir)?;
    ensure_private_dir(cache_dir)?;

    // Remove a stale socket left behind after an unclean exit.
    if let Err(err) = UnixStream::connect(runtime_sock)
        && err.kind() == io::ErrorKind::ConnectionRefused
        && fs::symlink_metadata(runtime_sock).is_ok_and(|m| !m.file_type().is_symlink())
    {
        let _ = fs::remove_file(runtime_sock);
    }

    let home_raw = env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "HOME is not set".to_string())?;
    let root = fs::canonicalize(&home_raw).map_err(|e| {
        format!(
            "cannot canonicalize HOME ({}): {e}",
            Path::new(&home_raw).display()
        )
    })?;
    let bin = find_helper_binary()?;

    let mut cmd = Command::new(&bin);
    cmd.arg("serve")
        .arg("--root")
        .arg(&root)
        .arg("--sock-dir")
        .arg(sock_dir)
        .arg("--cache-dir")
        .arg(cache_dir);
    #[cfg(target_os = "linux")]
    {
        cmd.arg("--daemon");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);

    let child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", bin.display()))?;
    let helper_pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(mut client) = HelperClient::connect_path(runtime_sock)
            && let Ok(hello) = client.request(json!({"op": "hello"}))
            && hello["ok"] == true
        {
            let rules = if hello["excluded_rules"].is_array() {
                hello["excluded_rules"].clone()
            } else {
                json!([{"kind": "hidden", "version": 1}])
            };
            write_shared_endpoint(cache_dir, helper_pid, runtime_sock, &root, &rules);
            drop(lock_guard);
            return Ok(client);
        }
        thread::sleep(Duration::from_millis(5));
    }

    drop(lock_guard);
    Err(format!(
        "hyperdrive-helper ({}) started but its socket {} did not answer within 3s\n  run 'hd doctor' for details",
        bin.display(),
        runtime_sock.display()
    ))
}

#[cfg(target_os = "linux")]
fn same_user_peer(stream: &UnixStream) -> bool {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    rc == 0
        && len as usize == std::mem::size_of::<libc::ucred>()
        && cred.uid == unsafe { libc::geteuid() }
}

#[cfg(target_os = "macos")]
fn same_user_peer(stream: &UnixStream) -> bool {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    unsafe {
        libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) == 0 && uid == libc::geteuid()
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn same_user_peer(stream: &UnixStream) -> bool {
    let _ = stream;
    true
}

/// Read-only health report: never spawns the helper. Returns (report, healthy).
pub fn doctor_report() -> (String, bool) {
    let mut lines = Vec::new();
    let mut connected: Option<(PathBuf, HelperClient)> = None;
    let probe = |label: &str, sock: &Path, lines: &mut Vec<String>| -> Option<HelperClient> {
        match HelperClient::connect_path(sock) {
            Ok(c) => {
                lines.push(format!("ok    {label}: {}", sock.display()));
                Some(c)
            }
            Err(e) => {
                lines.push(format!("--    {label}: {} ({e})", sock.display()));
                None
            }
        }
    };
    if let Some(explicit) = env::var_os("HYPERDRIVE_SOCK").filter(|s| !s.is_empty()) {
        let sock = PathBuf::from(explicit);
        if let Some(c) = probe("HYPERDRIVE_SOCK", &sock, &mut lines) {
            connected = Some((sock, c));
        }
    }
    if connected.is_none() {
        let sock = default_runtime_socket();
        if let Some(c) = probe("runtime socket", &sock, &mut lines) {
            connected = Some((sock, c));
        }
    }
    if connected.is_none()
        && let Ok(cache) = default_cache_dir()
    {
        match read_published_socket(&cache) {
            Some(sock) => {
                if let Some(c) = probe("published endpoint", &sock, &mut lines) {
                    connected = Some((sock, c));
                }
            }
            None => lines.push("--    published endpoint: none live".into()),
        }
    }
    let helper = find_helper_binary();
    match &helper {
        Ok(p) => lines.push(format!("ok    helper binary: {}", p.display())),
        Err(_) => {
            lines.push("--    helper binary: not found (PATH, beside hd, HYPERDRIVE_HELPER)".into())
        }
    }
    let healthy = match connected {
        Some((_, mut client)) => match client.request(json!({"op": "info"})) {
            Ok(info) if info["ok"] == true => {
                lines.push(format!(
                    "ok    helper pid {}: root {}, {} entries, coverage {}{}",
                    info["pid"].as_u64().unwrap_or(0),
                    info["root"].as_str().unwrap_or("-"),
                    info["entries"].as_u64().unwrap_or(0),
                    info["coverage"].as_str().unwrap_or("-"),
                    info["backend"]
                        .as_str()
                        .map(|b| format!(", backend {b}"))
                        .unwrap_or_default()
                ));
                true
            }
            Ok(info) => {
                lines.push(format!(
                    "FAIL  helper info: {}",
                    info["message"]
                        .as_str()
                        .or(info["error"].as_str())
                        .unwrap_or("error")
                ));
                false
            }
            Err(e) => {
                lines.push(format!("FAIL  helper info: {e}"));
                false
            }
        },
        None if helper.is_ok() => {
            lines.push("ok    helper not running; the next hd search starts it".into());
            true
        }
        None => {
            lines.push("FAIL  no running helper and no helper binary".into());
            lines.push(START_HINT.to_owned());
            false
        }
    };
    (lines.join("\n"), healthy)
}
