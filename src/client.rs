use serde_json::{Value, json};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ENDPOINT_VERSION: u64 = 1;
const ENDPOINT_MAX_BYTES: u64 = 4_096;
const ENDPOINT_FILE: &str = "hyperdrive-endpoint.json";
const ENDPOINT_LOCK: &str = "hyperdrive-endpoint.lock";
const IO_TIMEOUT: Duration = Duration::from_secs(20);
const SPAWN_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(target_os = "linux")]
const START_HINT: &str = "  fix: systemctl --user enable --now hyperdrive-helper.socket";
#[cfg(target_os = "macos")]
const START_HINT: &str = "  fix: open FastFinder.app or install hyperdrive-helper on PATH";
#[cfg(windows)]
const START_HINT: &str = "  fix: start FastFinder or install hyperdrive-helper.exe on PATH";
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
const START_HINT: &str = "  fix: start hyperdrive-helper (or the FastFinder app)";

/// Validates a local Windows Named Pipe path: `\\.\pipe\<single-segment>`, <= 255 chars, no NUL.
#[cfg(any(windows, test))]
pub fn validate_windows_pipe_name(raw: &str) -> bool {
    const PREFIX: &str = r"\\.\pipe\";
    if !raw.starts_with(PREFIX) || raw.len() <= PREFIX.len() || raw.len() > 255 {
        return false;
    }
    let rest = &raw[PREFIX.len()..];
    !rest.contains(['\\', '/', '\0'])
}

/// Strips Windows `\\?\` / `\\?\UNC\` verbatim prefixes so paths stay clean on CLI and IPC.
pub fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    let Some(s) = path.to_str() else {
        return path;
    };
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    if let Some(disk) = s.strip_prefix(r"\\?\") {
        return PathBuf::from(disk);
    }
    path
}

pub struct HelperClient {
    transport: platform::Transport,
    next_id: u64,
}

fn encode_request_with_id(id: u64, payload: &Value) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(256);
    if let Some(map) = payload.as_object() {
        write!(&mut buf, "{{\"id\":{id}").map_err(|e| format!("encode error: {e}"))?;
        for (k, v) in map {
            if k == "id" {
                continue;
            }
            buf.push(b',');
            serde_json::to_writer(&mut buf, k).map_err(|e| format!("encode error: {e}"))?;
            buf.push(b':');
            serde_json::to_writer(&mut buf, v).map_err(|e| format!("encode error: {e}"))?;
        }
        buf.extend_from_slice(b"}\n");
    } else {
        let mut owned = payload.clone();
        owned["id"] = id.into();
        serde_json::to_writer(&mut buf, &owned).map_err(|e| format!("encode error: {e}"))?;
        buf.push(b'\n');
    }
    Ok(buf)
}

impl HelperClient {
    pub fn connect_or_spawn() -> Result<Self, String> {
        let transport = platform::connect_or_spawn()?;
        Ok(Self {
            transport,
            next_id: 1,
        })
    }

    #[cfg(unix)]
    pub fn connect_unix(sock: &Path) -> Result<Self, String> {
        let transport = platform::Transport::connect(sock)
            .map_err(|e| format!("cannot connect to {}: {e}", sock.display()))?;
        Ok(Self {
            transport,
            next_id: 1,
        })
    }

    pub fn request(&mut self, payload: Value) -> Result<Value, String> {
        self.request_ref(&payload)
    }

    pub fn request_ref(&mut self, payload: &Value) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;

        let wire_mode = if self.transport.prefers_jsonl() {
            crate::wire::WireMode::Jsonl
        } else {
            crate::wire::client_wire_mode()
        };
        let buf = match wire_mode {
            crate::wire::WireMode::Binary => crate::wire::encode_binary_request(id, payload)?,
            crate::wire::WireMode::Jsonl => encode_request_with_id(id, payload)?,
        };
        let frame = match self.transport.exchange(&buf) {
            Ok(frame) => frame,
            Err(first_err) if id > 1 => {
                // Reconnect once if a long-lived client socket (e.g. hyperdrive-mcp) dropped
                // between calls due to daemon restart or idle timeout.
                let fresh = platform::connect_or_spawn().map_err(|_| first_err)?;
                self.transport = fresh;
                self.transport.exchange(&buf)?
            }
            Err(err) => return Err(err),
        };
        crate::wire::decode_any_reply(&frame)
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

    /// Sends a request and, if the helper is still publishing its initial base (in either full
    /// `"coverage": "building"` or agent `"cov": "building"` + `"sr": "coverage_unverified"` form),
    /// polls briefly until the initial base is ready.
    pub fn request_waiting_for_base(
        &mut self,
        payload: Value,
        wait_for_base: bool,
    ) -> Result<Value, String> {
        let mut reply = self.request_ref(&payload)?;
        if !wait_for_base {
            return Ok(reply);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut delay = Duration::from_millis(10);
        while reply_needs_base_wait(&reply) && Instant::now() < deadline {
            thread::sleep(delay);
            delay = (delay * 2).min(Duration::from_millis(50));
            reply = self.request_ref(&payload)?;
        }
        Ok(reply)
    }
}

fn reply_needs_base_wait(reply: &Value) -> bool {
    if reply["ok"] != true {
        return false;
    }
    let cov = reply["coverage"].as_str().or_else(|| reply["cov"].as_str());
    if cov != Some("building") {
        return false;
    }
    let cov_reason = reply["coverage_reason"].as_str();
    let sr = reply["scope_reason"]
        .as_str()
        .or_else(|| reply["sr"].as_str());
    cov_reason == Some("no base") || sr == Some("coverage_unverified")
}

/// Read-only health report: never spawns the helper. Returns (report, healthy).
pub fn doctor_report(prog: &str) -> (String, bool) {
    platform::doctor_report(prog)
}

#[inline]
fn os_supports_hdb1_wire() -> bool {
    cfg!(any(target_os = "macos", target_os = "linux"))
}

#[inline]
fn hello_supports_hdb1_for_os(hello: &Value, os_supports_wire: bool) -> bool {
    os_supports_wire && hello["binary_wire"].as_bool() == Some(true)
}

#[inline]
fn endpoint_supports_hdb1_for_os(val: &Value, os_supports_wire: bool) -> bool {
    os_supports_wire && val["wire"].as_str() == Some("hdb1")
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::io::BufReader;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;

    pub struct Transport {
        reader: BufReader<UnixStream>,
        writer: UnixStream,
        legacy_jsonl: bool,
    }

    impl Transport {
        #[inline]
        pub fn prefers_jsonl(&self) -> bool {
            #[cfg(feature = "hardened")]
            {
                false
            }
            #[cfg(not(feature = "hardened"))]
            {
                self.legacy_jsonl
            }
        }

        pub fn connect(sock: &Path) -> io::Result<Self> {
            let stream = UnixStream::connect(sock)?;
            if !same_user_peer(&stream) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "helper socket belongs to another user",
                ));
            }
            stream.set_read_timeout(Some(IO_TIMEOUT))?;
            stream.set_write_timeout(Some(IO_TIMEOUT))?;
            let writer = stream.try_clone()?;
            Ok(Self {
                reader: BufReader::with_capacity(16 * 1024, stream),
                writer,
                legacy_jsonl: false,
            })
        }

        pub fn exchange(&mut self, req_bytes: &[u8]) -> Result<Vec<u8>, String> {
            self.writer
                .write_all(req_bytes)
                .and_then(|()| self.writer.flush())
                .map_err(|e| format!("helper write failed: {e}"))?;
            crate::wire::read_reply_frame(&mut self.reader)
        }
    }

    pub fn connect_or_spawn() -> Result<Transport, String> {
        if let Some(explicit) = env::var_os("HYPERDRIVE_SOCK").filter(|s| !s.is_empty()) {
            let sock = PathBuf::from(explicit);
            return Transport::connect(&sock).map_err(|e| {
                format!(
                    "cannot connect to HYPERDRIVE_SOCK ({}): {e}\n  fix: unset HYPERDRIVE_SOCK, or point it at a running helper socket\n  run 'hyp doctor' for details",
                    sock.display()
                )
            });
        }

        let runtime_sock = default_runtime_socket();
        if let Ok(t) = Transport::connect(&runtime_sock) {
            return Ok(t);
        }
        if let Some(canon_sock) = canonical_runtime_socket()
            && canon_sock != runtime_sock
            && let Ok(t) = Transport::connect(&canon_sock)
        {
            return Ok(t);
        }

        let cache_dir = default_cache_dir()?;
        if let Some((ep_sock, supports_hdb1)) = read_published_socket(&cache_dir)
            && let Ok(mut t) = Transport::connect(&ep_sock)
        {
            t.legacy_jsonl = !supports_hdb1;
            return Ok(t);
        }

        spawn_daemon_and_connect(&runtime_sock, &cache_dir)
    }

    pub fn runtime_socket_from(xdg: Option<&std::ffi::OsStr>, uid: u32) -> PathBuf {
        if let Some(xdg) = xdg.filter(|s| !s.is_empty()) {
            return PathBuf::from(xdg).join("hyperdrive/hyperdrive.sock");
        }
        #[cfg(target_os = "macos")]
        {
            PathBuf::from(format!("/private/tmp/hyperdrive-{uid}/hyperdrive.sock"))
        }
        #[cfg(not(target_os = "macos"))]
        {
            PathBuf::from(format!("/tmp/hyperdrive-{uid}/hyperdrive.sock"))
        }
    }

    pub fn canonical_runtime_socket_from(
        xdg: Option<&std::ffi::OsStr>,
        uid: u32,
    ) -> Option<PathBuf> {
        if let Some(xdg) = xdg.filter(|s| !s.is_empty()) {
            return fs::canonicalize(xdg)
                .ok()
                .map(|base| base.join("hyperdrive/hyperdrive.sock"));
        }
        #[cfg(target_os = "macos")]
        {
            let _ = uid;
            None
        }
        #[cfg(not(target_os = "macos"))]
        {
            fs::canonicalize("/tmp")
                .ok()
                .map(|tmp| tmp.join(format!("hyperdrive-{uid}/hyperdrive.sock")))
        }
    }

    pub fn default_runtime_socket() -> PathBuf {
        let xdg = env::var_os("XDG_RUNTIME_DIR");
        let uid = unsafe { libc::geteuid() };
        runtime_socket_from(xdg.as_deref(), uid)
    }

    fn canonical_runtime_socket() -> Option<PathBuf> {
        let xdg = env::var_os("XDG_RUNTIME_DIR");
        let uid = unsafe { libc::geteuid() };
        canonical_runtime_socket_from(xdg.as_deref(), uid)
    }

    #[cfg(target_os = "macos")]
    fn darwin_user_cache_dir() -> Option<PathBuf> {
        use std::os::unix::ffi::OsStringExt as _;
        let length =
            unsafe { libc::confstr(libc::_CS_DARWIN_USER_CACHE_DIR, std::ptr::null_mut(), 0) };
        if length == 0 || length > 4096 {
            return None;
        }
        let mut bytes = vec![0u8; length];
        if unsafe {
            libc::confstr(
                libc::_CS_DARWIN_USER_CACHE_DIR,
                bytes.as_mut_ptr().cast(),
                bytes.len(),
            )
        } != length
            || bytes.pop() != Some(0)
            || bytes.contains(&0)
        {
            return None;
        }
        fs::canonicalize(std::ffi::OsString::from_vec(bytes)).ok()
    }

    pub fn default_cache_dir() -> Result<PathBuf, String> {
        if let Some(xdg) = env::var_os("XDG_CACHE_HOME").filter(|s| !s.is_empty()) {
            let base = fs::canonicalize(&xdg).unwrap_or_else(|_| PathBuf::from(xdg));
            return Ok(base.join("ca.talk2me.fastfinder/hyperdrive"));
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(user_cache) = darwin_user_cache_dir() {
                return Ok(user_cache.join("ca.talk2me.fastfinder/hyperdrive"));
            }
        }
        let home = env::var_os("HOME")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "HOME is not set".to_string())?;
        let base = fs::canonicalize(&home).unwrap_or_else(|_| PathBuf::from(home));
        Ok(base.join(".cache/ca.talk2me.fastfinder/hyperdrive"))
    }

    fn pid_alive(pid: u32) -> bool {
        pid > 0 && unsafe { libc::kill(pid as libc::pid_t, 0) } == 0
    }

    fn read_published_socket(cache_dir: &Path) -> Option<(PathBuf, bool)> {
        let ep_path = cache_dir.parent()?.join(ENDPOINT_FILE);
        let meta = fs::symlink_metadata(&ep_path).ok()?;
        if !meta.file_type().is_file()
            || meta.len() > ENDPOINT_MAX_BYTES
            || meta.uid() != unsafe { libc::geteuid() }
        {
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
        let supports_hdb1 = endpoint_supports_hdb1_for_os(&val, os_supports_hdb1_wire());
        Some((PathBuf::from(endpoint), supports_hdb1))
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
            .custom_flags(libc::O_NOFOLLOW)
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
        supports_hdb1: bool,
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
        let wire = if supports_hdb1 { "hdb1" } else { "jsonl" };
        let record = json!({
            "v": ENDPOINT_VERSION,
            "wire": wire,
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

    pub fn find_helper_binary() -> Result<PathBuf, String> {
        if let Some(explicit) = env::var_os("HYPERDRIVE_HELPER").filter(|s| !s.is_empty()) {
            let path = PathBuf::from(explicit);
            if is_executable(&path) {
                return Ok(path);
            }
        }
        if let Ok(exe) = env::current_exe() {
            for base in [
                exe.parent().map(Path::to_path_buf),
                fs::canonicalize(&exe)
                    .ok()
                    .and_then(|c| c.parent().map(Path::to_path_buf)),
            ]
            .into_iter()
            .flatten()
            {
                let sibling = base.join("hyperdrive-helper");
                if is_executable(&sibling) {
                    return Ok(sibling);
                }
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
        #[cfg(target_os = "macos")]
        {
            let app_bundle =
                Path::new("/Applications/FastFinder.app/Contents/MacOS/hyperdrive-helper");
            if is_executable(app_bundle) {
                return Ok(app_bundle.to_path_buf());
            }
            if let Some(home) = env::var_os("HOME").filter(|s| !s.is_empty()) {
                let user_app = PathBuf::from(home)
                    .join("Applications/FastFinder.app/Contents/MacOS/hyperdrive-helper");
                if is_executable(&user_app) {
                    return Ok(user_app);
                }
            }
            let brew = Path::new("/opt/homebrew/bin/hyperdrive-helper");
            if is_executable(brew) {
                return Ok(brew.to_path_buf());
            }
        }
        for std_dir in ["/usr/local/bin", "/usr/bin"] {
            let candidate = Path::new(std_dir).join("hyperdrive-helper");
            if is_executable(&candidate) {
                return Ok(candidate);
            }
        }
        Err(format!(
            "hyperdrive-helper is not running and its binary was not found\n{START_HINT}\n   or: install hyperdrive-helper on PATH (or beside hyp), or set HYPERDRIVE_HELPER\n  run 'hyp doctor' for details"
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

    fn spawn_once(
        bin: &Path,
        root: &Path,
        sock_dir: &Path,
        cache_dir: &Path,
        runtime_sock: &Path,
        with_daemon_flag: bool,
    ) -> Result<Result<(Transport, u32, Value), bool>, String> {
        let mut cmd = Command::new(bin);
        cmd.arg("serve")
            .arg("--root")
            .arg(root)
            .arg("--sock-dir")
            .arg(sock_dir)
            .arg("--cache-dir")
            .arg(cache_dir);
        if with_daemon_flag {
            cmd.arg("--daemon");
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn {}: {e}", bin.display()))?;
        let helper_pid = child.id();

        let deadline = Instant::now() + SPAWN_TIMEOUT;
        while Instant::now() < deadline {
            if let Ok(mut transport) = Transport::connect(runtime_sock) {
                transport.legacy_jsonl = !cfg!(feature = "hardened");
                let mut client = HelperClient {
                    transport,
                    next_id: 1,
                };
                if let Ok(hello) = client.request(json!({"op": "hello"}))
                    && hello["ok"] == true
                {
                    transport = client.transport;
                    return Ok(Ok((transport, helper_pid, hello)));
                }
            }
            if let Ok(Some(status)) = child.try_wait() {
                // Early exit (e.g. an older macOS FastFinder.app helper that predates --daemon).
                return Ok(Err(!status.success()));
            }
            thread::sleep(Duration::from_millis(10));
        }
        Ok(Err(false))
    }

    fn spawn_daemon_and_connect(
        runtime_sock: &Path,
        cache_dir: &Path,
    ) -> Result<Transport, String> {
        let lock_guard = acquire_endpoint_lock(cache_dir, Duration::from_secs(3));

        if let Ok(t) = Transport::connect(runtime_sock) {
            return Ok(t);
        }
        if let Some((ep_sock, supports_hdb1)) = read_published_socket(cache_dir)
            && let Ok(mut t) = Transport::connect(&ep_sock)
        {
            t.legacy_jsonl = !supports_hdb1;
            return Ok(t);
        }

        let sock_dir_raw = runtime_sock
            .parent()
            .ok_or_else(|| format!("invalid socket path: {}", runtime_sock.display()))?;
        ensure_private_dir(sock_dir_raw)?;
        ensure_private_dir(cache_dir)?;

        let sock_dir =
            fs::canonicalize(sock_dir_raw).unwrap_or_else(|_| sock_dir_raw.to_path_buf());
        let cache_canon = fs::canonicalize(cache_dir).unwrap_or_else(|_| cache_dir.to_path_buf());
        let sock_canon = sock_dir.join(
            runtime_sock
                .file_name()
                .unwrap_or_else(|| std::ffi::OsStr::new("hyperdrive.sock")),
        );

        // Remove a stale socket left behind after an unclean exit.
        if let Err(err) = UnixStream::connect(&sock_canon)
            && err.kind() == io::ErrorKind::ConnectionRefused
            && fs::symlink_metadata(&sock_canon).is_ok_and(|m| !m.file_type().is_symlink())
        {
            let _ = fs::remove_file(&sock_canon);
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

        let attempt = spawn_once(&bin, &root, &sock_dir, &cache_canon, &sock_canon, true)?;
        let (transport, helper_pid, hello) = match attempt {
            Ok(ok) => ok,
            Err(early_fail) if early_fail && cfg!(target_os = "macos") => {
                match spawn_once(&bin, &root, &sock_dir, &cache_canon, &sock_canon, false)? {
                    Ok(ok) => ok,
                    Err(_) => {
                        drop(lock_guard);
                        return Err(format!(
                            "hyperdrive-helper ({}) exited before answering on {}\n  run 'hyp doctor' for details",
                            bin.display(),
                            sock_canon.display()
                        ));
                    }
                }
            }
            Err(_) => {
                drop(lock_guard);
                return Err(format!(
                    "hyperdrive-helper ({}) started but its socket {} did not answer within {}s\n  run 'hyp doctor' for details",
                    bin.display(),
                    sock_canon.display(),
                    SPAWN_TIMEOUT.as_secs()
                ));
            }
        };

        let rules = if hello["excluded_rules"].is_array() {
            hello["excluded_rules"].clone()
        } else {
            json!([{"kind": "hidden", "version": 1}])
        };
        let supports_hdb1 = hello_supports_hdb1_for_os(&hello, os_supports_hdb1_wire());
        write_shared_endpoint(
            &cache_canon,
            helper_pid,
            &sock_canon,
            &root,
            &rules,
            supports_hdb1,
        );
        drop(lock_guard);
        let mut transport = transport;
        transport.legacy_jsonl = !supports_hdb1;
        Ok(transport)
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

    pub fn doctor_report(prog: &str) -> (String, bool) {
        let mut lines = Vec::new();
        let mut connected: Option<(PathBuf, HelperClient)> = None;
        let probe = |label: &str, sock: &Path, lines: &mut Vec<String>| -> Option<HelperClient> {
            match Transport::connect(sock) {
                Ok(t) => {
                    lines.push(format!("ok    {label}: {}", sock.display()));
                    Some(HelperClient {
                        transport: t,
                        next_id: 1,
                    })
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
            } else if let Some(canon) = canonical_runtime_socket()
                && canon != sock
                && let Some(c) = probe("runtime socket", &canon, &mut lines)
            {
                connected = Some((canon, c));
            }
        }
        match default_cache_dir() {
            Ok(cache) => {
                lines.push(format!("ok    cache dir: {}", cache.display()));
                if connected.is_none() {
                    match read_published_socket(&cache) {
                        Some((sock, supports_hdb1)) => {
                            if let Some(mut c) = probe("published endpoint", &sock, &mut lines) {
                                c.transport.legacy_jsonl = !supports_hdb1;
                                connected = Some((sock, c));
                            }
                        }
                        None => lines.push("--    published endpoint: none live".into()),
                    }
                }
            }
            Err(e) => lines.push(format!("--    cache dir: unavailable ({e})")),
        }
        let helper = find_helper_binary();
        match &helper {
            Ok(p) => lines.push(format!("ok    helper binary: {}", p.display())),
            Err(_) => {
                lines.push(format!(
                    "--    helper binary: not found (PATH, beside {prog}, FastFinder.app, HYPERDRIVE_HELPER)"
                ));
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
                lines.push(format!(
                    "ok    helper not running; the next {prog} search starts it"
                ));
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
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::os::windows::process::CommandExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_BUSY, STILL_ACTIVE,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OVERLAPPED, ReadFile, SECURITY_IDENTIFICATION, WriteFile,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CreateEventW, GetExitCodeProcess, OpenProcess,
        PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
    };

    const MAX_REPLY_BYTES: usize = 64 * 1024 * 1024;

    struct OverlappedOp<'a> {
        file: &'a File,
        _event: OwnedHandle,
        overlapped: Box<OVERLAPPED>,
        pending: bool,
    }

    impl<'a> OverlappedOp<'a> {
        fn new(file: &'a File) -> io::Result<Self> {
            let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
            if ev.is_null() {
                return Err(io::Error::last_os_error());
            }
            let owned = unsafe { OwnedHandle::from_raw_handle(ev) };
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = ev;
            Ok(Self {
                file,
                _event: owned,
                overlapped: Box::new(ov),
                pending: false,
            })
        }

        fn finish(&mut self, deadline: Instant) -> io::Result<usize> {
            loop {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "helper pipe timed out",
                    ));
                }
                let wait_ms = rem.as_millis().clamp(1, 50) as u32;
                match unsafe { WaitForSingleObject(self.overlapped.hEvent, wait_ms) } {
                    WAIT_OBJECT_0 => {
                        let mut n = 0u32;
                        let ok = unsafe {
                            GetOverlappedResult(
                                self.file.as_raw_handle(),
                                &*self.overlapped,
                                &mut n,
                                0,
                            )
                        };
                        self.pending = false;
                        if ok != 0 {
                            return Ok(n as usize);
                        }
                        return Err(io::Error::last_os_error());
                    }
                    WAIT_TIMEOUT => {}
                    _ => return Err(io::Error::last_os_error()),
                }
            }
        }
    }

    impl Drop for OverlappedOp<'_> {
        fn drop(&mut self) {
            if self.pending {
                unsafe {
                    let h = self.file.as_raw_handle();
                    CancelIoEx(h, &*self.overlapped);
                    let mut n = 0u32;
                    GetOverlappedResult(h, &*self.overlapped, &mut n, 1);
                }
            }
        }
    }

    fn pipe_transfer(
        file: &File,
        buf: &mut [u8],
        write: bool,
        deadline: Instant,
    ) -> io::Result<usize> {
        let mut op = OverlappedOp::new(file)?;
        let h = file.as_raw_handle();
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let ok = unsafe {
            if write {
                WriteFile(h, buf.as_ptr(), len, null_mut(), &mut *op.overlapped)
            } else {
                ReadFile(h, buf.as_mut_ptr(), len, null_mut(), &mut *op.overlapped)
            }
        };
        let res = if ok != 0 {
            op.pending = true;
            op.finish(deadline)
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_IO_PENDING as i32) {
                op.pending = true;
                op.finish(deadline)
            } else {
                Err(err)
            }
        };
        match res {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "helper closed pipe",
            )),
            Err(e) if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "helper closed pipe",
            )),
            other => other,
        }
    }

    pub struct Transport {
        file: File,
        buf: Vec<u8>,
        legacy_jsonl: bool,
    }

    impl Transport {
        #[inline]
        pub fn prefers_jsonl(&self) -> bool {
            #[cfg(feature = "hardened")]
            {
                false
            }
            #[cfg(not(feature = "hardened"))]
            {
                self.legacy_jsonl
            }
        }

        fn connect(pipe: &str, expected_pid: Option<u32>, timeout: Duration) -> io::Result<Self> {
            if !validate_windows_pipe_name(pipe) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid local Windows pipe name: {pipe}"),
                ));
            }
            let pipe_path = Path::new(pipe);
            let wide: Vec<u16> = pipe_path.as_os_str().encode_wide().chain(Some(0)).collect();
            let deadline = Instant::now() + timeout;
            let file = loop {
                match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(FILE_FLAG_OVERLAPPED)
                    .security_qos_flags(SECURITY_IDENTIFICATION)
                    .open(pipe_path)
                {
                    Ok(f) => break f,
                    Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "timed out waiting for busy helper pipe",
                            ));
                        }
                        let wait_ms = rem.as_millis().clamp(1, 200) as u32;
                        unsafe {
                            WaitNamedPipeW(wide.as_ptr(), wait_ms);
                        }
                    }
                    Err(e) => return Err(e),
                }
            };
            if let Some(expected) = expected_pid {
                let mut server_pid = 0u32;
                if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut server_pid) }
                    != 0
                    && server_pid != 0
                    && server_pid != expected
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "named pipe server PID did not match published endpoint",
                    ));
                }
            }
            let force_binary =
                env::var_os("HYPERDRIVE_WIRE").is_some_and(|v| v.eq_ignore_ascii_case("binary"));
            Ok(Self {
                file,
                buf: Vec::with_capacity(8192),
                legacy_jsonl: !force_binary,
            })
        }

        pub fn exchange(&mut self, req_bytes: &[u8]) -> Result<Vec<u8>, String> {
            let deadline = Instant::now() + IO_TIMEOUT;
            let mut sent = 0usize;
            while sent < req_bytes.len() {
                let mut chunk = req_bytes[sent..].to_vec();
                let n = pipe_transfer(&self.file, &mut chunk, true, deadline)
                    .map_err(|e| format!("helper write failed: {e}"))?;
                sent += n;
            }
            let mut scratch = vec![0u8; 16 * 1024];
            loop {
                if self.buf.first() == Some(&crate::wire::WIRE_MAGIC[0]) {
                    if self.buf.len() >= crate::wire::HEADER_LEN {
                        if self.buf[0..4] != crate::wire::WIRE_MAGIC {
                            return Err("malformed helper binary frame magic".into());
                        }
                        let payload_len =
                            u32::from_le_bytes(self.buf[6..10].try_into().unwrap()) as usize;
                        if payload_len > MAX_REPLY_BYTES {
                            return Err("helper reply exceeded maximum size".into());
                        }
                        let total = crate::wire::HEADER_LEN + payload_len;
                        if self.buf.len() >= total {
                            let frame: Vec<u8> = self.buf.drain(..total).collect();
                            return Ok(frame);
                        }
                    }
                } else if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = self.buf.drain(..=pos).collect();
                    return Ok(line);
                }
                if self.buf.len() > MAX_REPLY_BYTES + crate::wire::HEADER_LEN {
                    return Err("helper reply exceeded maximum size".into());
                }
                let n = pipe_transfer(&self.file, &mut scratch, false, deadline)
                    .map_err(|e| format!("helper read failed: {e}"))?;
                self.buf.extend_from_slice(&scratch[..n]);
            }
        }
    }

    pub fn connect_or_spawn() -> Result<Transport, String> {
        if let Some(explicit) = env::var_os("HYPERDRIVE_SOCK").filter(|s| !s.is_empty()) {
            let pipe = explicit.to_string_lossy().into_owned();
            return Transport::connect(&pipe, None, Duration::from_secs(3)).map_err(|e| {
                format!(
                    "cannot connect to HYPERDRIVE_SOCK ({pipe}): {e}\n  fix: unset HYPERDRIVE_SOCK, or point it at a running \\\\.\\pipe\\... helper pipe\n  run 'hyp doctor' for details"
                )
            });
        }

        let cache_dir = default_cache_dir()?;
        if let Some((ep_pipe, helper_pid, supports_hdb1)) = read_published_pipe(&cache_dir)
            && let Ok(mut t) =
                Transport::connect(&ep_pipe, Some(helper_pid), Duration::from_secs(2))
        {
            if supports_hdb1 {
                t.legacy_jsonl = false;
            }
            return Ok(t);
        }

        if let Ok(t) = Transport::connect(
            r"\\.\pipe\hyperdrive-helper",
            None,
            Duration::from_millis(250),
        ) {
            return Ok(t);
        }

        spawn_daemon_and_connect(&cache_dir)
    }

    pub fn default_cache_dir() -> Result<PathBuf, String> {
        if let Some(explicit) = env::var_os("HYPERDRIVE_CACHE_DIR").filter(|s| !s.is_empty()) {
            return Ok(PathBuf::from(explicit));
        }
        let local = env::var_os("LOCALAPPDATA")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "LOCALAPPDATA is not set".to_string())?;
        Ok(PathBuf::from(local)
            .join("FastFinder")
            .join("Cache")
            .join("hyperdrive"))
    }

    fn pid_alive(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return false;
        }
        let mut code = 0u32;
        let running =
            unsafe { GetExitCodeProcess(handle, &mut code) } != 0 && code == STILL_ACTIVE as u32;
        unsafe {
            CloseHandle(handle);
        }
        running
    }

    fn read_published_pipe(cache_dir: &Path) -> Option<(String, u32, bool)> {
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
        if !validate_windows_pipe_name(endpoint) {
            return None;
        }
        let supports_hdb1 = endpoint_supports_hdb1_for_os(&val, os_supports_hdb1_wire());
        Some((endpoint.to_owned(), helper_pid, supports_hdb1))
    }

    fn acquire_endpoint_lock(cache_dir: &Path, timeout: Duration) -> Option<File> {
        let parent = cache_dir.parent()?;
        fs::create_dir_all(parent).ok()?;
        let lock_path = parent.join(ENDPOINT_LOCK);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)
            .ok()?;
        let deadline = Instant::now() + timeout;
        loop {
            match file.try_lock() {
                Ok(()) => return Some(file),
                Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => return None,
            }
        }
    }

    fn write_shared_endpoint(
        cache_dir: &Path,
        helper_pid: u32,
        pipe: &str,
        root: &Path,
        rules: &Value,
        supports_hdb1: bool,
    ) {
        let Some(parent) = cache_dir.parent() else {
            return;
        };
        let _ = fs::create_dir_all(parent);
        let started_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let wire = if supports_hdb1 { "hdb1" } else { "jsonl" };
        let record = json!({
            "v": ENDPOINT_VERSION,
            "wire": wire,
            "owner": "agent",
            "owner_pid": helper_pid,
            "helper_pid": helper_pid,
            "endpoint": pipe,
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
                .open(&tmp_path)?;
            f.write_all(&serde_json::to_vec(&record)?)?;
            f.sync_all()?;
            fs::rename(&tmp_path, &ep_path)
        })();
        if written.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
    }

    pub fn find_helper_binary() -> Result<PathBuf, String> {
        if let Some(explicit) = env::var_os("HYPERDRIVE_HELPER").filter(|s| !s.is_empty()) {
            let path = PathBuf::from(explicit);
            if path.is_file() {
                return Ok(path);
            }
        }
        if let Ok(exe) = env::current_exe() {
            for base in [
                exe.parent().map(Path::to_path_buf),
                fs::canonicalize(&exe)
                    .ok()
                    .and_then(|c| c.parent().map(Path::to_path_buf)),
            ]
            .into_iter()
            .flatten()
            {
                let sibling = base.join("hyperdrive-helper.exe");
                if sibling.is_file() {
                    return Ok(sibling);
                }
            }
        }
        if let Some(path_var) = env::var_os("PATH") {
            for entry in env::split_paths(&path_var) {
                let candidate = entry.join("hyperdrive-helper.exe");
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
        if let Some(local) = env::var_os("LOCALAPPDATA").filter(|s| !s.is_empty()) {
            let cand = PathBuf::from(local)
                .join("Programs")
                .join("FastFinder")
                .join("hyperdrive-helper.exe");
            if cand.is_file() {
                return Ok(cand);
            }
        }
        if let Some(pf) = env::var_os("ProgramFiles").filter(|s| !s.is_empty()) {
            let cand = PathBuf::from(pf)
                .join("FastFinder")
                .join("hyperdrive-helper.exe");
            if cand.is_file() {
                return Ok(cand);
            }
        }
        Err(format!(
            "hyperdrive-helper.exe is not running and its binary was not found\n{START_HINT}\n   or: install hyperdrive-helper.exe on PATH (or beside hyp.exe), or set HYPERDRIVE_HELPER\n  run 'hyp doctor' for details"
        ))
    }

    fn spawn_once(
        bin: &Path,
        root: &Path,
        pipe: &str,
        cache_dir: &Path,
        with_daemon_flag: bool,
    ) -> Result<Result<(Transport, u32, Value), bool>, String> {
        let mut cmd = Command::new(bin);
        cmd.arg("serve")
            .arg("--root")
            .arg(root)
            .arg("--sock-dir")
            .arg(pipe)
            .arg("--cache-dir")
            .arg(cache_dir);
        if with_daemon_flag {
            cmd.arg("--daemon");
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn {}: {e}", bin.display()))?;
        let helper_pid = child.id();

        let deadline = Instant::now() + SPAWN_TIMEOUT;
        while Instant::now() < deadline {
            if let Ok(mut transport) =
                Transport::connect(pipe, Some(helper_pid), Duration::from_millis(250))
            {
                let mut client = HelperClient {
                    transport,
                    next_id: 1,
                };
                if let Ok(hello) = client.request(json!({"op": "hello"}))
                    && hello["ok"] == true
                {
                    transport = client.transport;
                    return Ok(Ok((transport, helper_pid, hello)));
                }
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Ok(Err(!status.success()));
            }
            thread::sleep(Duration::from_millis(15));
        }
        Ok(Err(false))
    }

    fn spawn_daemon_and_connect(cache_dir: &Path) -> Result<Transport, String> {
        let lock_guard = acquire_endpoint_lock(cache_dir, Duration::from_secs(3));

        if let Some((ep_pipe, helper_pid, supports_hdb1)) = read_published_pipe(cache_dir)
            && let Ok(mut t) =
                Transport::connect(&ep_pipe, Some(helper_pid), Duration::from_secs(2))
        {
            if supports_hdb1 {
                t.legacy_jsonl = false;
            }
            return Ok(t);
        }

        fs::create_dir_all(cache_dir)
            .map_err(|e| format!("cannot create {}: {e}", cache_dir.display()))?;

        let home_raw = env::var_os("USERPROFILE")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "USERPROFILE is not set".to_string())?;
        let root = strip_verbatim_prefix(fs::canonicalize(&home_raw).map_err(|e| {
            format!(
                "cannot canonicalize USERPROFILE ({}): {e}",
                Path::new(&home_raw).display()
            )
        })?);
        let bin = find_helper_binary()?;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let pipe = format!(
            r"\\.\pipe\fastfinder-hyperdrive-cli-{}-{now_ms}",
            std::process::id()
        );

        let attempt = spawn_once(&bin, &root, &pipe, cache_dir, true)?;
        let (transport, helper_pid, hello) = match attempt {
            Ok(ok) => ok,
            Err(true) => match spawn_once(&bin, &root, &pipe, cache_dir, false)? {
                Ok(ok) => ok,
                Err(_) => {
                    drop(lock_guard);
                    return Err(format!(
                        "hyperdrive-helper.exe ({}) exited before answering on {pipe}\n  run 'hyp doctor' for details",
                        bin.display()
                    ));
                }
            },
            Err(false) => {
                drop(lock_guard);
                return Err(format!(
                    "hyperdrive-helper.exe ({}) started but its pipe {pipe} did not answer within {}s\n  run 'hyp doctor' for details",
                    bin.display(),
                    SPAWN_TIMEOUT.as_secs()
                ));
            }
        };

        let rules = if hello["excluded_rules"].is_array() {
            hello["excluded_rules"].clone()
        } else {
            json!([{"kind": "hidden", "version": 1}])
        };
        let supports_hdb1 = hello_supports_hdb1_for_os(&hello, os_supports_hdb1_wire());
        write_shared_endpoint(cache_dir, helper_pid, &pipe, &root, &rules, supports_hdb1);
        drop(lock_guard);
        let mut transport = transport;
        transport.legacy_jsonl = !supports_hdb1;
        Ok(transport)
    }

    pub fn doctor_report(prog: &str) -> (String, bool) {
        let mut lines = Vec::new();
        let mut connected: Option<HelperClient> = None;

        if let Some(explicit) = env::var_os("HYPERDRIVE_SOCK").filter(|s| !s.is_empty()) {
            let pipe = explicit.to_string_lossy().into_owned();
            match Transport::connect(&pipe, None, Duration::from_secs(2)) {
                Ok(t) => {
                    lines.push(format!("ok    HYPERDRIVE_SOCK: {pipe}"));
                    connected = Some(HelperClient {
                        transport: t,
                        next_id: 1,
                    });
                }
                Err(e) => lines.push(format!("--    HYPERDRIVE_SOCK: {pipe} ({e})")),
            }
        }

        match default_cache_dir() {
            Ok(cache) => {
                lines.push(format!("ok    cache dir: {}", cache.display()));
                if connected.is_none() {
                    match read_published_pipe(&cache) {
                        Some((pipe, pid, supports_hdb1)) => {
                            match Transport::connect(&pipe, Some(pid), Duration::from_secs(2)) {
                                Ok(mut t) => {
                                    if supports_hdb1 {
                                        t.legacy_jsonl = false;
                                    }
                                    lines.push(format!(
                                        "ok    published endpoint: {pipe} (pid {pid})"
                                    ));
                                    connected = Some(HelperClient {
                                        transport: t,
                                        next_id: 1,
                                    });
                                }
                                Err(e) => {
                                    lines.push(format!("--    published endpoint: {pipe} ({e})"));
                                }
                            }
                        }
                        None => lines.push("--    published endpoint: none live".into()),
                    }
                }
            }
            Err(e) => lines.push(format!("--    cache dir: unavailable ({e})")),
        }

        let helper = find_helper_binary();
        match &helper {
            Ok(p) => lines.push(format!("ok    helper binary: {}", p.display())),
            Err(_) => {
                lines.push(format!(
                    "--    helper binary: not found (PATH, beside {prog}.exe, FastFinder install, HYPERDRIVE_HELPER)"
                ));
            }
        }

        let healthy = match connected {
            Some(mut client) => match client.request(json!({"op": "info"})) {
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
                lines.push(format!(
                    "ok    helper not running; the next {prog} search starts it"
                ));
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_windows_named_pipe_names() {
        assert!(validate_windows_pipe_name(
            r"\\.\pipe\fastfinder-hyperdrive-123"
        ));
        assert!(!validate_windows_pipe_name(r"\\.\pipe\"));
        assert!(!validate_windows_pipe_name(r"\\server\pipe\fastfinder"));
        assert!(!validate_windows_pipe_name(r"\\.\pipe\nested\name"));
        assert!(!validate_windows_pipe_name(r"\\.\pipe\slash/name"));
        assert!(!validate_windows_pipe_name("\\\\.\\pipe\\nul\0byte"));
        assert!(!validate_windows_pipe_name(&format!(
            r"\\.\pipe\{}",
            "a".repeat(250)
        )));
    }

    #[test]
    fn strips_windows_verbatim_prefixes() {
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(r"\\?\C:\Users\godot")),
            PathBuf::from(r"C:\Users\godot")
        );
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(r"\\?\UNC\server\share\dir")),
            PathBuf::from(r"\\server\share\dir")
        );
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from("/Users/godot")),
            PathBuf::from("/Users/godot")
        );
    }

    #[test]
    fn encode_request_with_id_borrows_and_replaces_existing_id() {
        let payload = json!({
            "id": 999,
            "op": "grep",
            "pattern": "foo\"bar",
            "exts": ["rs", "py"]
        });
        let raw = encode_request_with_id(7, &payload).unwrap();
        assert!(raw.ends_with(b"\n"));
        let decoded: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(decoded["id"], 7);
        assert_eq!(decoded["op"], "grep");
        assert_eq!(decoded["pattern"], "foo\"bar");
        assert_eq!(decoded["exts"], json!(["rs", "py"]));
        // Caller payload is untouched and key "id" appears exactly once on the wire.
        assert_eq!(payload["id"], 999);
        assert_eq!(
            std::str::from_utf8(&raw)
                .unwrap()
                .matches("\"id\":")
                .count(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn request_ref_and_wait_for_base_retry_over_unix_socket() {
        use std::io::BufReader;
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("hd-client-ref-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("h.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let big_payload = "x".repeat(24 * 1024);
        let big_for_srv = big_payload.clone();
        let srv = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut seen_ids = Vec::new();
            for step in 0..3 {
                let (bin_op, req) = crate::wire::mock_read_request(&mut reader)
                    .unwrap()
                    .unwrap();
                let id = req["id"].as_u64().unwrap();
                seen_ids.push(id);
                let reply = match step {
                    0 => json!({"id": id, "ok": true, "blob": big_for_srv}),
                    1 => {
                        json!({"id": id, "ok": true, "coverage": "building", "coverage_reason": "no base"})
                    }
                    _ => json!({"id": id, "ok": true, "coverage": "complete", "op": req["op"]}),
                };
                crate::wire::mock_write_reply(&mut writer, bin_op, &reply).unwrap();
            }
            seen_ids
        });

        let mut client = HelperClient::connect_unix(&sock).unwrap();
        let ask = json!({"op": "grep", "pattern": "alpha"});
        let r1 = client.request_ref(&ask).unwrap();
        assert_eq!(r1["ok"], true);
        assert_eq!(r1["blob"].as_str(), Some(big_payload.as_str()));

        let r2 = client
            .request_waiting_for_base(json!({"op": "find", "q": "beta"}), true)
            .unwrap();
        assert_eq!(r2["ok"], true);
        assert_eq!(r2["coverage"], "complete");
        assert_eq!(r2["op"], "find");

        assert_eq!(srv.join().unwrap(), vec![1, 2, 3]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn request_waiting_for_base_polls_agent_compact_building_and_respects_no_wait() {
        use std::io::BufReader;
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("hd-client-agwait-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("h.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            for step in 0..3 {
                let (bin_op, req) = crate::wire::mock_read_request(&mut reader)
                    .unwrap()
                    .unwrap();
                let id = req["id"].as_u64().unwrap();
                let reply = match step {
                    0 | 2 => json!({
                        "id": id,
                        "ok": true,
                        "b": "/r",
                        "m": 0,
                        "us": 0,
                        "f": [],
                        "cov": "building",
                        "sr": "coverage_unverified"
                    }),
                    _ => json!({
                        "id": id,
                        "ok": true,
                        "b": "/r",
                        "m": 1,
                        "us": 42,
                        "f": [["src/lib.rs", 1, ["1:pub fn ok() {}"]]]
                    }),
                };
                crate::wire::mock_write_reply(&mut writer, bin_op, &reply).unwrap();
            }
        });

        let mut client = HelperClient::connect_unix(&sock).unwrap();
        let wait_rep = client
            .request_waiting_for_base(
                json!({"op": "grep", "format": "agent", "pattern": "ok"}),
                true,
            )
            .unwrap();
        assert_eq!(wait_rep["m"], 1, "{wait_rep}");

        let nowait_rep = client
            .request_waiting_for_base(
                json!({"op": "grep", "format": "agent", "pattern": "ok"}),
                false,
            )
            .unwrap();
        assert_eq!(nowait_rep["m"], 0, "{nowait_rep}");
        assert_eq!(nowait_rep["cov"], "building", "{nowait_rep}");

        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn runtime_socket_fast_path_skips_canonicalize_and_fallback_resolves_symlink() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("hd-rt-sock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real_dir = base.join("real");
        let link_dir = base.join("link");
        fs::create_dir_all(&real_dir).unwrap();
        symlink(&real_dir, &link_dir).unwrap();

        let fast = platform::runtime_socket_from(Some(link_dir.as_os_str()), 1000);
        assert_eq!(fast, link_dir.join("hyperdrive/hyperdrive.sock"));

        let canon = platform::canonical_runtime_socket_from(Some(link_dir.as_os_str()), 1000)
            .expect("canonical fallback");
        assert_eq!(
            canon,
            fs::canonicalize(&real_dir)
                .unwrap()
                .join("hyperdrive/hyperdrive.sock")
        );
        assert_ne!(fast, canon);

        #[cfg(target_os = "linux")]
        {
            let linux_default = platform::runtime_socket_from(None, 4242);
            assert_eq!(
                linux_default,
                PathBuf::from("/tmp/hyperdrive-4242/hyperdrive.sock")
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_defaults_use_canonical_private_tmp_and_darwin_cache_dir() {
        if env::var_os("XDG_RUNTIME_DIR").is_none() {
            let sock = platform::default_runtime_socket();
            assert!(
                sock.to_string_lossy()
                    .starts_with("/private/tmp/hyperdrive-"),
                "expected /private/tmp/hyperdrive-*, got {}",
                sock.display()
            );
        }
        if env::var_os("XDG_CACHE_HOME").is_none() {
            let cache = platform::default_cache_dir().unwrap();
            assert!(
                cache.ends_with("ca.talk2me.fastfinder/hyperdrive"),
                "unexpected cache dir {}",
                cache.display()
            );
            assert!(
                !cache.to_string_lossy().contains("/.cache/"),
                "macOS cache dir must not default to ~/.cache: {}",
                cache.display()
            );
        }
    }

    #[test]
    fn hdb1_wire_negotiation_requires_both_hello_capability_and_supported_os() {
        assert!(hello_supports_hdb1_for_os(
            &json!({"ok": true, "binary_wire": true}),
            true
        ));
        assert!(!hello_supports_hdb1_for_os(&json!({"ok": true}), true));
        assert!(!hello_supports_hdb1_for_os(
            &json!({"ok": true, "binary_wire": true}),
            false
        ));
        assert!(endpoint_supports_hdb1_for_os(
            &json!({"wire": "hdb1"}),
            true
        ));
        assert!(!endpoint_supports_hdb1_for_os(
            &json!({"wire": "jsonl"}),
            true
        ));
        assert!(!endpoint_supports_hdb1_for_os(&json!({}), true));
        assert!(!endpoint_supports_hdb1_for_os(
            &json!({"wire": "hdb1"}),
            false
        ));
    }
}
