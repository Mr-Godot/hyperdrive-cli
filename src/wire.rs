//! Compact Binary Opcode IPC wire codec (`HDB1` v1) for `hyp` / `hyperdrive-mcp` <-> `hyperdrive-helper`.
//!
//! Pure MIT zero-IP thin-client codec (depends only on `std` and `serde_json`).
//!
//! Frame layout (`10 + payload_len` bytes):
//! - `[0..4]`: 4-byte frame magic `HDB1` (`[0x48, 0x44, 0x42, 0x31]`; byte 0 is `0x48 != b'{'`,
//!   enabling O(1) first-byte auto-detection alongside legacy JSONL on `hyperdrive-helper`).
//! - `[4]`: `u8` wire version (`1`).
//! - `[5]`: `u8` binary opcode (`0x01..=0x10` for requests, `0x7F` custom op; `0x80 | op` for replies).
//! - `[6..10]`: `u32` little-endian `payload_len`.
//! - `[10..14]`: `u32` little-endian per-frame nonce.
//! - `[14..10 + payload_len]`: SplitMix64-masked compact dictionary-indexed binary TLV payload
//!   (1-byte dictionary tags for 120+ known IPC keys & enum strings, varint integers, zero
//!   plaintext JSON keys on the wire).

use serde_json::{Map, Number, Value};
use std::io::{self, BufRead, Write};

pub const WIRE_MAGIC: [u8; 4] = *b"HDB1";
pub const WIRE_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 10;
pub const MAX_CLIENT_FRAME_BYTES: usize = 64 * 1024 * 1024;

pub const OP_HANDSHAKE: u8 = 0x01; // "hello"
pub const OP_INFO: u8 = 0x02; // "info"
pub const OP_ROOTS: u8 = 0x03; // "roots"
pub const OP_FIND: u8 = 0x04; // "find"
pub const OP_GREP: u8 = 0x05; // "grep"
pub const OP_SIZES: u8 = 0x06; // "sizes"
pub const OP_RECENT: u8 = 0x07; // "recent"
pub const OP_NODES: u8 = 0x08; // "nodes"
pub const OP_GREP_INDEX: u8 = 0x09; // "grep_index"
pub const OP_HIDDEN_INDEX: u8 = 0x0A; // "hidden_index"
pub const OP_ADD_ROOT: u8 = 0x0B; // "add_root"
pub const OP_REMOVE_ROOT: u8 = 0x0C; // "remove_root"
pub const OP_SHUTDOWN: u8 = 0x0D; // "shutdown"
pub const OP_MESH_FEDERATE: u8 = 0x0E; // "mesh_federate"
pub const OP_SHARE_ROOT: u8 = 0x0F; // "share_root"
pub const OP_STATUS: u8 = 0x10; // "status"
pub const OP_CUSTOM: u8 = 0x7F;
pub const REPLY_BIT: u8 = 0x80;

const TAG_NULL: u8 = 0;
const TAG_FALSE: u8 = 1;
const TAG_TRUE: u8 = 2;
const TAG_U64: u8 = 3;
const TAG_I64: u8 = 4;
const TAG_F64: u8 = 5;
const TAG_DICT_STR: u8 = 6;
const TAG_RAW_STR: u8 = 7;
const TAG_ARRAY: u8 = 8;
const TAG_OBJECT: u8 = 9;

const ID_NULL: u8 = 0;
const ID_U64: u8 = 1;
const ID_VAL: u8 = 2;

/// Static dictionary of known IPC field names and enum values (max 127 entries so `idx < 0x80`
/// encodes as a 1-byte key tag).
const DICT: &[&str] = &[
    "id",
    "op",
    "ok",
    "error",
    "message",
    "pattern",
    "patterns",
    "mode",
    "case",
    "output",
    "format",
    "scope",
    "root",
    "roots",
    "paths",
    "path",
    "path_hex",
    "q",
    "words",
    "not_words",
    "not_path_words",
    "words_in_path",
    "name_is",
    "globs",
    "not_globs",
    "ext",
    "exts",
    "ext_kinds",
    "kind",
    "prefix",
    "suffix",
    "size_min",
    "size_max",
    "mtime_min",
    "mtime_max",
    "since",
    "limit",
    "offset",
    "cursor",
    "next_cursor",
    "show_hidden",
    "finder_hidden",
    "heatmap",
    "directory_heatmap",
    "hits",
    "files",
    "folders",
    "matches",
    "total",
    "total_files",
    "total_matches",
    "total_matching_files",
    "truncated",
    "took_us",
    "prune_us",
    "scan_us",
    "coverage",
    "coverage_reason",
    "hidden_coverage",
    "scope_verified",
    "scope_reason",
    "excluded_roots",
    "excluded_rules",
    "base_generation",
    "view_revision",
    "candidates",
    "scanned",
    "trigram",
    "trigram_used",
    "trigram_pruned",
    "no_trigram",
    "scan_complete",
    "invert_match",
    "files_without_match",
    "only_matching",
    "line_regexp",
    "before_context",
    "after_context",
    "stats",
    "accounting",
    "_acct",
    "max_files",
    "max_matches",
    "max_per_file",
    "max_columns",
    "max_filesize",
    "token_budget",
    "b",
    "m",
    "us",
    "f",
    "cov",
    "sr",
    "hm",
    "trunc",
    "hid",
    "complete",
    "partial",
    "building",
    "stale",
    "unavailable",
    "off",
    "ready",
    "literal",
    "regex",
    "symbol",
    "full",
    "agent",
    "count",
    "file",
    "dir",
    "link",
    "bytes",
    "size",
    "mtime",
    "enabled",
    "action",
    "wait",
    "pid",
    "entries",
    "version",
    "proto",
    "engine",
    "hyperdrive",
    "tier",
    "mesh_federate",
    "tier_capability_required",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireMode {
    Binary,
    Jsonl,
}

/// Returns the active client wire format: binary opcode framing by default, with
/// `HYPERDRIVE_WIRE=json` honored only in non-hardened dev/test builds.
#[inline]
pub fn client_wire_mode() -> WireMode {
    #[cfg(not(feature = "hardened"))]
    {
        if std::env::var_os("HYPERDRIVE_WIRE").is_some_and(|v| v.eq_ignore_ascii_case("json")) {
            return WireMode::Jsonl;
        }
    }
    WireMode::Binary
}

#[inline]
pub fn opcode_for_op(op: &str) -> u8 {
    match op {
        "hello" | "handshake" => OP_HANDSHAKE,
        "info" => OP_INFO,
        "roots" => OP_ROOTS,
        "find" => OP_FIND,
        "grep" => OP_GREP,
        "sizes" => OP_SIZES,
        "recent" => OP_RECENT,
        "nodes" => OP_NODES,
        "grep_index" => OP_GREP_INDEX,
        "hidden_index" => OP_HIDDEN_INDEX,
        "add_root" => OP_ADD_ROOT,
        "remove_root" => OP_REMOVE_ROOT,
        "shutdown" => OP_SHUTDOWN,
        "mesh_federate" => OP_MESH_FEDERATE,
        "share_root" => OP_SHARE_ROOT,
        "status" => OP_STATUS,
        _ => OP_CUSTOM,
    }
}

#[inline]
pub fn op_for_opcode(opcode: u8) -> Option<&'static str> {
    match opcode & !REPLY_BIT {
        OP_HANDSHAKE => Some("hello"),
        OP_INFO => Some("info"),
        OP_ROOTS => Some("roots"),
        OP_FIND => Some("find"),
        OP_GREP => Some("grep"),
        OP_SIZES => Some("sizes"),
        OP_RECENT => Some("recent"),
        OP_NODES => Some("nodes"),
        OP_GREP_INDEX => Some("grep_index"),
        OP_HIDDEN_INDEX => Some("hidden_index"),
        OP_ADD_ROOT => Some("add_root"),
        OP_REMOVE_ROOT => Some("remove_root"),
        OP_SHUTDOWN => Some("shutdown"),
        OP_MESH_FEDERATE => Some("mesh_federate"),
        OP_SHARE_ROOT => Some("share_root"),
        OP_STATUS => Some("status"),
        _ => None,
    }
}

#[inline]
fn dict_index(s: &str) -> Option<u8> {
    debug_assert!(DICT.len() < 128);
    DICT.iter().position(|&entry| entry == s).map(|i| i as u8)
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn apply_stream_mask(nonce: u32, version: u8, opcode: u8, data: &mut [u8]) {
    let base_seed = (u64::from(nonce) << 16)
        ^ (u64::from(version) << 8)
        ^ u64::from(opcode)
        ^ 0x6A09_E667_F3BC_C908;
    for (block_idx, chunk) in data.chunks_mut(8).enumerate() {
        let ks = splitmix64(base_seed ^ (block_idx as u64)).to_le_bytes();
        for (b, &k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= k;
        }
    }
}

#[inline]
fn push_varint_u64(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v & 0x7F) as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
fn read_varint_u64(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let &b = buf
            .get(*pos)
            .ok_or_else(|| "truncated binary wire varint".to_owned())?;
        *pos += 1;
        val |= u64::from(b & 0x7F) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    Err("binary wire varint overflow".into())
}

#[inline]
fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
fn zigzag_decode(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
}

fn encode_key(key: &str, out: &mut Vec<u8>) {
    if let Some(idx) = dict_index(key) {
        out.push(idx);
    } else {
        out.push(0x80);
        push_varint_u64(key.len() as u64, out);
        out.extend_from_slice(key.as_bytes());
    }
}

fn decode_key(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    let &tag = buf
        .get(*pos)
        .ok_or_else(|| "truncated binary wire key".to_owned())?;
    *pos += 1;
    if tag < 0x80 {
        let s = DICT
            .get(tag as usize)
            .ok_or_else(|| "unknown binary wire dictionary key".to_owned())?;
        Ok((*s).to_owned())
    } else if tag == 0x80 {
        let len = read_varint_u64(buf, pos)? as usize;
        let end = pos
            .checked_add(len)
            .filter(|&e| e <= buf.len())
            .ok_or_else(|| "truncated binary wire raw key".to_owned())?;
        let s = std::str::from_utf8(&buf[*pos..end])
            .map_err(|_| "invalid UTF-8 key in binary wire".to_owned())?;
        *pos = end;
        Ok(s.to_owned())
    } else {
        Err("invalid binary wire key tag".into())
    }
}

fn encode_value(val: &Value, out: &mut Vec<u8>) {
    match val {
        Value::Null => out.push(TAG_NULL),
        Value::Bool(false) => out.push(TAG_FALSE),
        Value::Bool(true) => out.push(TAG_TRUE),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                out.push(TAG_U64);
                push_varint_u64(u, out);
            } else if let Some(i) = n.as_i64() {
                out.push(TAG_I64);
                push_varint_u64(zigzag_encode(i), out);
            } else {
                let f = n.as_f64().unwrap_or(0.0);
                out.push(TAG_F64);
                out.extend_from_slice(&f.to_le_bytes());
            }
        }
        Value::String(s) => {
            if let Some(idx) = dict_index(s) {
                out.push(TAG_DICT_STR);
                out.push(idx);
            } else {
                out.push(TAG_RAW_STR);
                push_varint_u64(s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
        }
        Value::Array(arr) => {
            out.push(TAG_ARRAY);
            push_varint_u64(arr.len() as u64, out);
            for item in arr {
                encode_value(item, out);
            }
        }
        Value::Object(map) => {
            out.push(TAG_OBJECT);
            push_varint_u64(map.len() as u64, out);
            for (k, v) in map {
                encode_key(k, out);
                encode_value(v, out);
            }
        }
    }
}

fn decode_value(buf: &[u8], pos: &mut usize, depth: usize) -> Result<Value, String> {
    if depth > 64 {
        return Err("binary wire nesting depth exceeded".into());
    }
    let &tag = buf
        .get(*pos)
        .ok_or_else(|| "truncated binary wire value".to_owned())?;
    *pos += 1;
    match tag {
        TAG_NULL => Ok(Value::Null),
        TAG_FALSE => Ok(Value::Bool(false)),
        TAG_TRUE => Ok(Value::Bool(true)),
        TAG_U64 => Ok(Value::Number(Number::from(read_varint_u64(buf, pos)?))),
        TAG_I64 => Ok(Value::Number(Number::from(zigzag_decode(read_varint_u64(
            buf, pos,
        )?)))),
        TAG_F64 => {
            let end = pos
                .checked_add(8)
                .filter(|&e| e <= buf.len())
                .ok_or_else(|| "truncated binary wire f64".to_owned())?;
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[*pos..end]);
            *pos = end;
            let f = f64::from_le_bytes(b);
            Ok(Number::from_f64(f).map_or(Value::Null, Value::Number))
        }
        TAG_DICT_STR => {
            let &idx = buf
                .get(*pos)
                .ok_or_else(|| "truncated binary wire dict str".to_owned())?;
            *pos += 1;
            let s = DICT
                .get(idx as usize)
                .ok_or_else(|| "unknown binary wire dict str".to_owned())?;
            Ok(Value::String((*s).to_owned()))
        }
        TAG_RAW_STR => {
            let len = read_varint_u64(buf, pos)? as usize;
            let end = pos
                .checked_add(len)
                .filter(|&e| e <= buf.len())
                .ok_or_else(|| "truncated binary wire string".to_owned())?;
            let s = std::str::from_utf8(&buf[*pos..end])
                .map_err(|_| "invalid UTF-8 string in binary wire".to_owned())?;
            *pos = end;
            Ok(Value::String(s.to_owned()))
        }
        TAG_ARRAY => {
            let count = read_varint_u64(buf, pos)? as usize;
            if count > buf.len().saturating_sub(*pos) {
                return Err("binary wire array count exceeds payload".into());
            }
            let mut arr = Vec::with_capacity(count.min(4096));
            for _ in 0..count {
                arr.push(decode_value(buf, pos, depth + 1)?);
            }
            Ok(Value::Array(arr))
        }
        TAG_OBJECT => {
            let count = read_varint_u64(buf, pos)? as usize;
            if count > buf.len().saturating_sub(*pos) {
                return Err("binary wire object count exceeds payload".into());
            }
            let mut map = Map::with_capacity(count.min(256));
            for _ in 0..count {
                let k = decode_key(buf, pos)?;
                let v = decode_value(buf, pos, depth + 1)?;
                map.insert(k, v);
            }
            Ok(Value::Object(map))
        }
        _ => Err("unknown binary wire value tag".into()),
    }
}

/// Encodes a client request with explicit `id` into a binary `HDB1` frame.
pub fn encode_binary_request(id: u64, payload: &Value) -> Result<Vec<u8>, String> {
    let map = payload
        .as_object()
        .ok_or_else(|| "binary wire request must be an object".to_owned())?;
    let op_str = map.get("op").and_then(Value::as_str).unwrap_or("find");
    let opcode = opcode_for_op(op_str);
    let strip_op = opcode != OP_CUSTOM && map.contains_key("op");

    let nonce = (id as u32)
        .wrapping_mul(0x9E37_79B1)
        .wrapping_add(0x517C_C1B7)
        ^ (std::process::id().rotate_left(7));

    let mut body = Vec::with_capacity(128);
    body.push(ID_U64);
    push_varint_u64(id, &mut body);

    let field_count = map
        .keys()
        .filter(|k| k.as_str() != "id" && (!strip_op || k.as_str() != "op"))
        .count();
    push_varint_u64(field_count as u64, &mut body);
    for (k, v) in map {
        if k == "id" || (strip_op && k == "op") {
            continue;
        }
        encode_key(k, &mut body);
        encode_value(v, &mut body);
    }

    apply_stream_mask(nonce, WIRE_VERSION, opcode, &mut body);
    let payload_len = u32::try_from(4 + body.len())
        .map_err(|_| "binary request payload exceeds u32".to_owned())?;

    let mut frame = Vec::with_capacity(HEADER_LEN + 4 + body.len());
    frame.extend_from_slice(&WIRE_MAGIC);
    frame.push(WIRE_VERSION);
    frame.push(opcode);
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(&nonce.to_le_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Encodes a server/mock reply into a binary `HDB1` frame (`REPLY_BIT | req_opcode`).
pub fn encode_binary_reply(req_opcode: u8, reply: &Value) -> Result<Vec<u8>, String> {
    let map = reply
        .as_object()
        .ok_or_else(|| "binary wire reply must be an object".to_owned())?;
    let opcode = req_opcode | REPLY_BIT;
    let id_val = map.get("id").unwrap_or(&Value::Null);
    let id_seed = id_val.as_u64().unwrap_or(0) as u32;
    let nonce = id_seed.wrapping_mul(0x85EB_CA6B) ^ 0xC2B2_AE35;

    let mut body = Vec::with_capacity(256);
    match id_val {
        Value::Null => body.push(ID_NULL),
        Value::Number(n) if n.as_u64().is_some() => {
            body.push(ID_U64);
            push_varint_u64(n.as_u64().unwrap(), &mut body);
        }
        other => {
            body.push(ID_VAL);
            encode_value(other, &mut body);
        }
    }

    let field_count = map.keys().filter(|k| k.as_str() != "id").count();
    push_varint_u64(field_count as u64, &mut body);
    for (k, v) in map {
        if k == "id" {
            continue;
        }
        encode_key(k, &mut body);
        encode_value(v, &mut body);
    }

    apply_stream_mask(nonce, WIRE_VERSION, opcode, &mut body);
    let payload_len =
        u32::try_from(4 + body.len()).map_err(|_| "binary reply payload exceeds u32".to_owned())?;

    let mut frame = Vec::with_capacity(HEADER_LEN + 4 + body.len());
    frame.extend_from_slice(&WIRE_MAGIC);
    frame.push(WIRE_VERSION);
    frame.push(opcode);
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(&nonce.to_le_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Decodes a complete binary `HDB1` frame (request or reply) back into `(opcode, Value)`.
pub fn decode_binary_frame(frame: &[u8]) -> Result<(u8, Value), String> {
    if frame.len() < HEADER_LEN + 4 {
        return Err("binary wire frame shorter than header".into());
    }
    if frame[0..4] != WIRE_MAGIC {
        return Err("invalid binary wire magic".into());
    }
    let version = frame[4];
    if version != WIRE_VERSION {
        return Err(format!("unsupported binary wire version {version}"));
    }
    let opcode = frame[5];
    let payload_len = u32::from_le_bytes(frame[6..10].try_into().unwrap()) as usize;
    if HEADER_LEN.checked_add(payload_len) != Some(frame.len()) || payload_len < 4 {
        return Err("binary wire frame length mismatch".into());
    }
    let nonce = u32::from_le_bytes(frame[10..14].try_into().unwrap());
    let mut body = frame[14..].to_vec();
    apply_stream_mask(nonce, version, opcode, &mut body);

    let mut pos = 0usize;
    let id_tag = *body
        .get(pos)
        .ok_or_else(|| "truncated binary wire id tag".to_owned())?;
    pos += 1;
    let id_val = match id_tag {
        ID_NULL => Value::Null,
        ID_U64 => Value::Number(Number::from(read_varint_u64(&body, &mut pos)?)),
        ID_VAL => decode_value(&body, &mut pos, 0)?,
        _ => return Err("invalid binary wire id tag".into()),
    };

    let field_count = read_varint_u64(&body, &mut pos)? as usize;
    if field_count > body.len().saturating_sub(pos) {
        return Err("binary wire field count exceeds payload".into());
    }
    let mut map = Map::with_capacity(field_count.min(256) + 2);
    map.insert("id".into(), id_val);
    if opcode & REPLY_BIT == 0
        && let Some(op_name) = op_for_opcode(opcode)
    {
        map.insert("op".into(), Value::String(op_name.to_owned()));
    }
    for _ in 0..field_count {
        let k = decode_key(&body, &mut pos)?;
        let v = decode_value(&body, &mut pos, 0)?;
        map.insert(k, v);
    }
    if pos != body.len() {
        return Err("trailing bytes in binary wire payload".into());
    }
    Ok((opcode, Value::Object(map)))
}

/// Decodes either a binary `HDB1` reply frame or a legacy JSONL reply slice.
pub fn decode_any_reply(raw: &[u8]) -> Result<Value, String> {
    if raw.starts_with(&WIRE_MAGIC) {
        decode_binary_frame(raw).map(|(_, v)| v)
    } else {
        serde_json::from_slice(raw).map_err(|e| format!("malformed helper reply: {e}"))
    }
}

/// Reads one reply frame (auto-detecting binary `HDB1` vs `\n`-delimited JSONL) from a `BufRead`.
pub fn read_reply_frame(reader: &mut impl BufRead) -> Result<Vec<u8>, String> {
    let mut first = [0u8; 1];
    match reader.read_exact(&mut first) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
            return Err("helper closed connection".into());
        }
        Err(e) => return Err(format!("helper read failed: {e}")),
    }
    if first[0] == WIRE_MAGIC[0] {
        let mut rest_hdr = [0u8; HEADER_LEN - 1];
        reader
            .read_exact(&mut rest_hdr)
            .map_err(|e| format!("helper binary header read failed: {e}"))?;
        let mut hdr = [0u8; HEADER_LEN];
        hdr[0] = first[0];
        hdr[1..].copy_from_slice(&rest_hdr);
        if hdr[0..4] != WIRE_MAGIC {
            return Err("malformed helper binary frame magic".into());
        }
        let payload_len = u32::from_le_bytes(hdr[6..10].try_into().unwrap()) as usize;
        if payload_len > MAX_CLIENT_FRAME_BYTES {
            return Err("helper reply exceeded maximum size".into());
        }
        let mut frame = vec![0u8; HEADER_LEN + payload_len];
        frame[..HEADER_LEN].copy_from_slice(&hdr);
        reader
            .read_exact(&mut frame[HEADER_LEN..])
            .map_err(|e| format!("helper binary payload read failed: {e}"))?;
        Ok(frame)
    } else {
        let mut line = Vec::with_capacity(4096);
        line.push(first[0]);
        if first[0] != b'\n' {
            reader
                .read_until(b'\n', &mut line)
                .map_err(|e| format!("helper read failed: {e}"))?;
        }
        Ok(line)
    }
}

/// Auto-detecting request reader for mock Unix-socket test servers: accepts both `HDB1` binary
/// frames and `{...}\n` JSONL lines, returning `Ok(None)` on clean EOF.
pub fn mock_read_request(reader: &mut impl BufRead) -> io::Result<Option<(Option<u8>, Value)>> {
    let mut first = [0u8; 1];
    if reader.read(&mut first)? == 0 {
        return Ok(None);
    }
    if first[0] == WIRE_MAGIC[0] {
        let mut rest_hdr = [0u8; HEADER_LEN - 1];
        reader.read_exact(&mut rest_hdr)?;
        let mut hdr = [0u8; HEADER_LEN];
        hdr[0] = first[0];
        hdr[1..].copy_from_slice(&rest_hdr);
        if hdr[0..4] != WIRE_MAGIC {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad HDB1 magic"));
        }
        let payload_len = u32::from_le_bytes(hdr[6..10].try_into().unwrap()) as usize;
        let mut frame = vec![0u8; HEADER_LEN + payload_len];
        frame[..HEADER_LEN].copy_from_slice(&hdr);
        reader.read_exact(&mut frame[HEADER_LEN..])?;
        let (op, val) = decode_binary_frame(&frame)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Some((Some(op), val)))
    } else {
        let mut line = vec![first[0]];
        if first[0] != b'\n' {
            reader.read_until(b'\n', &mut line)?;
        }
        let val: Value = serde_json::from_slice(&line)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Some((None, val)))
    }
}

/// Writes a mock reply matching the wire mode returned by [`mock_read_request`].
pub fn mock_write_reply(
    writer: &mut impl Write,
    binary_opcode: Option<u8>,
    reply: &Value,
) -> io::Result<()> {
    if let Some(op) = binary_opcode {
        let frame = encode_binary_reply(op, reply)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        writer.write_all(&frame)?;
    } else {
        serde_json::to_writer(&mut *writer, reply)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        writer.write_all(b"\n")?;
    }
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn binary_wire_round_trips_and_leaks_zero_plaintext_json_keys() {
        let req = json!({
            "op": "grep",
            "pattern": "AuthTokenValidator",
            "mode": "symbol",
            "format": "agent",
            "scope": "/workspace/crates",
            "exts": ["rs", "toml"],
            "show_hidden": false,
            "max_files": 2000
        });
        let frame = encode_binary_request(7, &req).unwrap();
        assert_eq!(&frame[0..4], b"HDB1");
        assert_eq!(frame[4], 1);
        assert_eq!(frame[5], OP_GREP);

        // Raw wire capture MUST contain 0 plaintext JSON keys or values.
        for forbidden in [
            &b"pattern"[..],
            &b"AuthTokenValidator"[..],
            &b"format"[..],
            &b"scope"[..],
            &b"show_hidden"[..],
        ] {
            assert!(
                !frame.windows(forbidden.len()).any(|w| w == forbidden),
                "leaked plaintext {:?} in binary request frame",
                String::from_utf8_lossy(forbidden)
            );
        }

        let (op, decoded_req) = decode_binary_frame(&frame).unwrap();
        assert_eq!(op, OP_GREP);
        assert_eq!(decoded_req["id"], 7);
        assert_eq!(decoded_req["op"], "grep");
        assert_eq!(decoded_req["pattern"], "AuthTokenValidator");
        assert_eq!(decoded_req["exts"], json!(["rs", "toml"]));

        let rep = json!({
            "id": 7,
            "ok": true,
            "coverage": "complete",
            "trigram_used": true,
            "trigram_pruned": 49120,
            "matches": 3,
            "f": [["src/auth.rs", 2, ["14:pub struct AuthTokenValidator {"]]],
            "_acct": {"trigram_used": true, "scanned": 12}
        });
        let rep_frame = encode_binary_reply(op, &rep).unwrap();
        for forbidden in [
            &b"trigram_used"[..],
            &b"coverage"[..],
            &b"matches"[..],
            &b"_acct"[..],
        ] {
            assert!(
                !rep_frame.windows(forbidden.len()).any(|w| w == forbidden),
                "leaked plaintext {:?} in binary reply frame",
                String::from_utf8_lossy(forbidden)
            );
        }
        let decoded_rep = decode_any_reply(&rep_frame).unwrap();
        assert_eq!(decoded_rep, rep);
    }
}
