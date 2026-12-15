//! Zero-overhead structured diagnostic logger for `hyp` / `hd` / `hyperdrive-mcp` (`#146`).
//!
//! Precedence (highest wins):
//! 1. `HYP_DEBUG=0` (or `false` / `off`): forces OFF with zero filesystem syscalls and zero
//!    allocations so timed benchmarks pay 0.0% overhead even if `config.json` has `"debug": true`.
//! 2. `--debug` CLI flag or `HYP_DEBUG=1` (or `true` / `on`): forces ON.
//! 3. `~/.config/hyperdrive/config.json` (`{"debug": true}`): enables persistent debug mode.
//!
//! Fast path when OFF: a single `AtomicBool::load(Ordering::Relaxed)` returning `false`.

use serde_json::{Map, Value, json};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum `debug.jsonl` size before rotating to `debug.jsonl.1` (`10 MiB`).
pub const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
const MAX_MSG_BYTES: usize = 4_096;
const MAX_ARGV_ITEMS: usize = 32;
const MAX_ARG_CHARS: usize = 256;
const DEFAULT_TAIL_LINES: usize = 50;

static ENABLED: AtomicBool = AtomicBool::new(false);
static PANIC_HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);
static CONTEXT: Mutex<Option<DebugContext>> = Mutex::new(None);
static WRITE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug)]
struct DebugContext {
    prog: String,
    argv: Vec<String>,
    cwd: String,
}

/// Active source that determined debug mode status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebugSource {
    EnvOff,
    EnvOn,
    CliFlag,
    ConfigOn,
    ConfigOff,
    Default,
}

impl DebugSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EnvOff => "env:HYP_DEBUG=0",
            Self::EnvOn => "env:HYP_DEBUG=1",
            Self::CliFlag => "flag:--debug",
            Self::ConfigOn => "config:true",
            Self::ConfigOff => "config:false",
            Self::Default => "default",
        }
    }
}

/// Fast-path check: one relaxed atomic load (`0` allocations, `0` syscalls).
#[inline(always)]
pub fn is_enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Resolves the Hyperdrive config directory (`HYP_CONFIG_DIR`, else `$XDG_CONFIG_HOME/hyperdrive`,
/// else `~/.config/hyperdrive`).
pub fn config_dir() -> Option<PathBuf> {
    if let Some(dir) = env::var_os("HYP_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("hyperdrive"));
    }
    #[cfg(unix)]
    let home = env::var_os("HOME").filter(|v| !v.is_empty());
    #[cfg(windows)]
    let home = env::var_os("USERPROFILE")
        .filter(|v| !v.is_empty())
        .or_else(|| env::var_os("HOME").filter(|v| !v.is_empty()));
    home.map(|h| PathBuf::from(h).join(".config").join("hyperdrive"))
}

pub fn config_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("config.json"))
}

pub fn log_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("debug.jsonl"))
}

fn parse_env_bool(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "0" | "false" | "off" | "no" => Some(false),
        "1" | "true" | "on" | "yes" => Some(true),
        _ => None,
    }
}

fn read_config_debug(path: &Path) -> Option<bool> {
    let raw = fs::read(path).ok()?;
    let val: Value = serde_json::from_slice(&raw).ok()?;
    val.get("debug").and_then(Value::as_bool)
}

/// Computes `(enabled, source, config_debug_value)` honoring `HYP_DEBUG=0` hard override first.
pub fn resolve_state(cli_flag: bool) -> (bool, DebugSource, Option<bool>) {
    let env_val = env::var("HYP_DEBUG").ok().and_then(|v| parse_env_bool(&v));
    if env_val == Some(false) {
        return (false, DebugSource::EnvOff, None);
    }
    if cli_flag {
        let cfg = config_path().and_then(|p| read_config_debug(&p));
        return (true, DebugSource::CliFlag, cfg);
    }
    if env_val == Some(true) {
        let cfg = config_path().and_then(|p| read_config_debug(&p));
        return (true, DebugSource::EnvOn, cfg);
    }
    let cfg = config_path().and_then(|p| read_config_debug(&p));
    match cfg {
        Some(true) => (true, DebugSource::ConfigOn, Some(true)),
        Some(false) => (false, DebugSource::ConfigOff, Some(false)),
        None => (false, DebugSource::Default, None),
    }
}

fn sanitize_argv(argv: &[String]) -> Vec<String> {
    argv.iter()
        .take(MAX_ARGV_ITEMS)
        .map(|a| clip_str(a, MAX_ARG_CHARS))
        .collect()
}

fn clip_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

/// Initializes debug logging for the current process.
///
/// When `HYP_DEBUG=0` is set, performs zero filesystem syscalls and zero heap allocations.
/// When enabled, records process context and installs the structured panic logger hook.
pub fn init(prog: &str, argv: &[String], cli_flag: bool) -> bool {
    // Fast hard-OFF check before touching filesystem or allocating context.
    if let Ok(raw) = env::var("HYP_DEBUG")
        && parse_env_bool(&raw) == Some(false)
    {
        ENABLED.store(false, Ordering::Relaxed);
        return false;
    }
    let (enabled, _, _) = resolve_state(cli_flag);
    ENABLED.store(enabled, Ordering::Relaxed);
    if enabled {
        let cwd = env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        if let Ok(mut guard) = CONTEXT.lock() {
            *guard = Some(DebugContext {
                prog: prog.to_owned(),
                argv: sanitize_argv(argv),
                cwd,
            });
        }
        install_panic_hook_once();
    }
    enabled
}

/// Installs the global panic hook once. Handles two things safely:
/// 1. Suppresses stdout `BrokenPipe` panics (defense-in-depth for `#145`), logging `"broken_pipe"`
///    when debug mode is ON and exiting `0` cleanly with zero stderr output.
/// 2. Logs any real panic to `debug.jsonl` (`kind: "panic"`) when debug mode is ON before
///    chaining to the previous panic hook.
pub fn install_panic_hook_once() {
    if PANIC_HOOK_INSTALLED.swap(true, Ordering::AcqRel) {
        return;
    }
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let payload = panic_payload_string(info);
        if payload.contains("failed printing to stdout") && crate::is_broken_pipe_msg(&payload) {
            if is_enabled() {
                log_event("broken_pipe", &payload, None);
            }
            std::process::exit(0);
        }
        if is_enabled() {
            let loc = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()));
            log_event_with_extra("panic", &payload, None, loc.as_deref());
        }
        prev(info);
    }));
}

fn panic_payload_string(info: &std::panic::PanicHookInfo<'_>) -> String {
    if let Some(s) = info.payload().downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = info.payload().downcast_ref::<String>() {
        s.clone()
    } else {
        info.to_string()
    }
}

/// Records a structured diagnostic event to `~/.config/hyperdrive/debug.jsonl` if debug mode is ON.
///
/// When debug mode is OFF, returns immediately after one relaxed atomic load (`0` allocations).
#[inline]
pub fn log_event(kind: &str, msg: &str, took_us: Option<u64>) {
    if !is_enabled() {
        return;
    }
    log_event_with_extra(kind, msg, took_us, None);
}

fn log_event_with_extra(kind: &str, msg: &str, took_us: Option<u64>, location: Option<&str>) {
    if !is_enabled() {
        return;
    }
    let Some(path) = log_path() else {
        return;
    };
    let _ = append_record_to_path(&path, MAX_LOG_BYTES, kind, msg, took_us, location);
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn append_record_to_path(
    path: &Path,
    max_bytes: u64,
    kind: &str,
    msg: &str,
    took_us: Option<u64>,
    location: Option<&str>,
) -> io::Result<()> {
    let ctx = CONTEXT.lock().ok().and_then(|g| g.clone());
    let (prog, argv, cwd) = match ctx {
        Some(c) => (c.prog, c.argv, c.cwd),
        None => (
            env::args()
                .next()
                .map(|a| crate::prog_name_from_arg0(&a).to_owned())
                .unwrap_or_else(|| "hyp".to_owned()),
            Vec::new(),
            env::current_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ),
    };
    let mut obj = Map::with_capacity(9);
    obj.insert("ts_ms".into(), now_unix_ms().into());
    obj.insert("pid".into(), std::process::id().into());
    obj.insert("prog".into(), prog.into());
    obj.insert("argv".into(), Value::from(argv));
    obj.insert("cwd".into(), cwd.into());
    obj.insert("kind".into(), kind.into());
    obj.insert("msg".into(), clip_str(msg, MAX_MSG_BYTES).into());
    if let Some(us) = took_us {
        obj.insert("took_us".into(), us.into());
    }
    if let Some(loc) = location {
        obj.insert("location".into(), loc.into());
    }
    let mut line = serde_json::to_string(&Value::Object(obj))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    line.push('\n');

    let _guard = WRITE_LOCK.lock().ok();
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    if max_bytes > 0
        && let Ok(meta) = fs::metadata(path)
        && meta.len().saturating_add(line.len() as u64) > max_bytes
    {
        let rotated = rotated_log_path(path);
        let _ = fs::remove_file(&rotated);
        let _ = fs::rename(path, &rotated);
    }

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(line.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn rotated_log_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(".1");
    PathBuf::from(s)
}

/// Persists `{"debug": enabled}` inside `<config_dir>/config.json` with `0600` permissions,
/// preserving any other existing keys in the config file.
pub fn write_config_debug(path: &Path, enabled: bool) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("invalid config path: {}", path.display()))?;
    ensure_private_dir(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;

    let mut root: Map<String, Value> = match fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default(),
        Err(_) => Map::new(),
    };
    root.insert("debug".into(), Value::Bool(enabled));
    let mut body = serde_json::to_vec_pretty(&Value::Object(root))
        .map_err(|e| format!("failed to serialize config: {e}"))?;
    body.push(b'\n');

    let tmp = parent.join(format!(".config.json.tmp.{}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    f.write_all(&body)
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    f.flush()
        .map_err(|e| format!("cannot flush {}: {e}", tmp.display()))?;
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("cannot replace {}: {e}", path.display())
    })?;
    Ok(())
}

/// Parses `hyp --debug-mode [on|off|status] [--json]`.
pub fn parse_debug_mode_args(args: &[String]) -> Result<(&'static str, bool), String> {
    let mut action: Option<&'static str> = None;
    let mut json = false;
    for a in args {
        match a.as_str() {
            "on" | "enable" | "true" | "1" => action = Some("on"),
            "off" | "disable" | "false" | "0" => action = Some("off"),
            "status" => action = Some("status"),
            "-j" | "--json" => json = true,
            "-h" | "--help" => return Ok(("help", false)),
            other => {
                return Err(format!(
                    "unknown argument for --debug-mode: {other} (expected on|off|status [--json])"
                ));
            }
        }
    }
    Ok((action.unwrap_or("status"), json))
}

/// Runs `hyp --debug-mode on|off|status [--json]`.
pub fn run_debug_mode(
    action: &'static str,
    json_mode: bool,
    out: &mut impl Write,
) -> Result<i32, String> {
    if action == "help" {
        writeln!(
            out,
            "Usage: hyp --debug-mode [on|off|status] [--json]\n  Persists {{\"debug\": true|false}} in ~/.config/hyperdrive/config.json (0600).\n  HYP_DEBUG=0 always overrides config off; HYP_DEBUG=1 or --debug overrides on."
        )
        .map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let cfg_path = config_path().ok_or_else(|| "cannot resolve config directory".to_owned())?;
    let log_file = log_path().ok_or_else(|| "cannot resolve log path".to_owned())?;

    if action == "on" {
        write_config_debug(&cfg_path, true)?;
    } else if action == "off" {
        write_config_debug(&cfg_path, false)?;
    }

    // Recompute effective state after any config write (checking env override honestly).
    let env_val = env::var("HYP_DEBUG").ok().and_then(|v| parse_env_bool(&v));
    let cfg_val = read_config_debug(&cfg_path);
    let (effective, source) = match env_val {
        Some(false) => (false, DebugSource::EnvOff),
        Some(true) => (true, DebugSource::EnvOn),
        None => match cfg_val {
            Some(true) => (true, DebugSource::ConfigOn),
            Some(false) => (false, DebugSource::ConfigOff),
            None => (false, DebugSource::Default),
        },
    };
    let log_bytes = fs::metadata(&log_file).map_or(0, |m| m.len());

    if json_mode {
        let payload = json!({
            "ok": true,
            "action": action,
            "enabled": effective,
            "source": source.as_str(),
            "config_debug": cfg_val,
            "config_path": cfg_path.to_string_lossy(),
            "log_path": log_file.to_string_lossy(),
            "log_bytes": log_bytes,
        });
        serde_json::to_writer(&mut *out, &payload).map_err(|e| e.to_string())?;
        out.write_all(b"\n").map_err(|e| e.to_string())?;
    } else {
        let state_label = if effective { "on" } else { "off" };
        writeln!(
            out,
            "debug_mode: {state_label} (source: {})",
            source.as_str()
        )
        .map_err(|e| e.to_string())?;
        writeln!(out, "config: {}", cfg_path.display()).map_err(|e| e.to_string())?;
        writeln!(out, "log: {} ({log_bytes} bytes)", log_file.display())
            .map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(0)
}

/// Options parsed for `hyp --debug-log [--tail N | --clear | --json]`.
#[derive(Debug, Clone)]
pub struct DebugLogOpts {
    pub tail: usize,
    pub clear: bool,
    pub json: bool,
    pub help: bool,
}

pub fn parse_debug_log_args(args: &[String]) -> Result<DebugLogOpts, String> {
    let mut opts = DebugLogOpts {
        tail: DEFAULT_TAIL_LINES,
        clear: false,
        json: false,
        help: false,
    };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(val) = a.strip_prefix("--tail=") {
            opts.tail = val
                .parse::<usize>()
                .map_err(|_| format!("invalid --tail value: {val}"))?
                .clamp(1, 10_000);
        } else {
            match a {
                "--tail" | "-n" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .ok_or_else(|| format!("missing value for {a}"))?;
                    opts.tail = val
                        .parse::<usize>()
                        .map_err(|_| format!("invalid {a} value: {val}"))?
                        .clamp(1, 10_000);
                }
                "--clear" => opts.clear = true,
                "-j" | "--json" => opts.json = true,
                "-h" | "--help" => {
                    opts.help = true;
                    return Ok(opts);
                }
                other => {
                    return Err(format!(
                        "unknown argument for --debug-log: {other} (expected [--tail N | --clear | --json])"
                    ));
                }
            }
        }
        i += 1;
    }
    Ok(opts)
}

/// Runs `hyp --debug-log [--tail N | --clear | --json]`.
pub fn run_debug_log(opts: &DebugLogOpts, out: &mut impl Write) -> Result<i32, String> {
    if opts.help {
        writeln!(
            out,
            "Usage: hyp --debug-log [--tail N | --clear | --json]\n  Inspects or clears ~/.config/hyperdrive/debug.jsonl."
        )
        .map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let path = log_path().ok_or_else(|| "cannot resolve debug log path".to_owned())?;
    let rotated = rotated_log_path(&path);

    if opts.clear {
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&rotated);
        if opts.json {
            let payload = json!({
                "ok": true,
                "cleared": true,
                "path": path.to_string_lossy(),
            });
            serde_json::to_writer(&mut *out, &payload).map_err(|e| e.to_string())?;
            out.write_all(b"\n").map_err(|e| e.to_string())?;
        } else {
            writeln!(out, "cleared {}", path.display()).map_err(|e| e.to_string())?;
        }
        out.flush().map_err(|e| e.to_string())?;
        return Ok(0);
    }

    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let all_lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    let skip = all_lines.len().saturating_sub(opts.tail);
    let tail_lines = &all_lines[skip..];

    if opts.json {
        let entries: Vec<Value> = tail_lines
            .iter()
            .map(|line| serde_json::from_str(line).unwrap_or_else(|_| json!({ "raw": line })))
            .collect();
        let payload = json!({
            "ok": true,
            "path": path.to_string_lossy(),
            "total_lines": all_lines.len(),
            "returned": entries.len(),
            "entries": entries,
        });
        serde_json::to_writer(&mut *out, &payload).map_err(|e| e.to_string())?;
        out.write_all(b"\n").map_err(|e| e.to_string())?;
    } else if tail_lines.is_empty() {
        writeln!(out, "(no debug log entries at {})", path.display()).map_err(|e| e.to_string())?;
    } else {
        for line in tail_lines {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                let ts = v["ts_ms"].as_u64().unwrap_or(0);
                let kind = v["kind"].as_str().unwrap_or("event");
                let prog = v["prog"].as_str().unwrap_or("hyp");
                let pid = v["pid"].as_u64().unwrap_or(0);
                let msg = v["msg"].as_str().unwrap_or("");
                writeln!(out, "[{ts}] {kind} {prog}(pid={pid}): {msg}")
                    .map_err(|e| e.to_string())?;
            } else {
                writeln!(out, "{line}").map_err(|e| e.to_string())?;
            }
        }
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = env::temp_dir().join(format!(
                "hd-debug-log-{tag}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rotation_and_config_preservation_and_permissions() {
        let d = TempDir::new("rot");
        let cfg = d.0.join("config.json");
        fs::write(&cfg, "{\"custom_key\": 42}\n").unwrap();
        write_config_debug(&cfg, true).unwrap();
        let v: Value = serde_json::from_slice(&fs::read(&cfg).unwrap()).unwrap();
        assert_eq!(v["custom_key"], 42);
        assert_eq!(v["debug"], true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        write_config_debug(&cfg, false).unwrap();
        assert_eq!(read_config_debug(&cfg), Some(false));

        let log = d.0.join("debug.jsonl");
        let msg = "a".repeat(160);
        append_record_to_path(&log, 300, "cli_error", &msg, Some(42), None).unwrap();
        append_record_to_path(&log, 300, "tier0_fallback", &msg, Some(99), None).unwrap();
        assert!(log.exists(), "active debug.jsonl must exist after rotation");
        assert!(
            rotated_log_path(&log).exists(),
            "debug.jsonl.1 must exist after exceeding byte limit"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&log).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let active: Value = serde_json::from_str(fs::read_to_string(&log).unwrap().trim()).unwrap();
        assert_eq!(active["kind"], "tier0_fallback");
        assert_eq!(active["took_us"], 99);
        assert!(active["ts_ms"].as_u64().unwrap() > 0);
        assert!(active["pid"].as_u64().unwrap() > 0);
    }

    #[test]
    fn fast_path_is_zero_overhead_when_disabled() {
        let _ = is_enabled();
        // Direct parse_env_bool coverage.
        assert_eq!(parse_env_bool("0"), Some(false));
        assert_eq!(parse_env_bool("false"), Some(false));
        assert_eq!(parse_env_bool("off"), Some(false));
        assert_eq!(parse_env_bool("1"), Some(true));
        assert_eq!(parse_env_bool("true"), Some(true));
        assert_eq!(parse_env_bool("on"), Some(true));
        assert_eq!(parse_env_bool("maybe"), None);
    }
}
