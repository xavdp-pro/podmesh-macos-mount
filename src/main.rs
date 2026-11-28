// SPDX-License-Identifier: MPL-2.0
// PodMesh macOS Native Drive Mount Utility (podmesh-macos-mount v2.5.3)
// Native Finder & FUSE-T / macFUSE Mount Utility for Apple macOS (macos-workstation: Apple Silicon & Intel)

#![forbid(unsafe_code)]

use std::collections::hash_map::RandomState;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

const LAUNCHD_LABEL: &str = "pro.xavdp.podmesh-mount";
const KEYCHAIN_SERVICE: &str = "podmesh-macos-mount";
const RC_ADDR: &str = "127.0.0.1:5572";
const RC_USER: &str = "podmesh";
const DEFAULT_VFS_CACHE_MAX_SIZE: &str = "10G";
const STRANDED_CACHE_RECEIPT_PATH: &str = "/tmp/podmesh-macos-stranded-cache.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FuseBackend {
    FuseT(String),
    MacFuse(String),
    NativeNfsLoopback(String),
    Unknown,
}

impl FuseBackend {
    pub fn description(&self) -> String {
        match self {
            FuseBackend::FuseT(path) => {
                format!(
                    "FUSE-T (Kextless NFSv4 Loopback, 100% SIP-Compliant) [{}]",
                    path
                )
            }
            FuseBackend::MacFuse(path) => {
                format!("macFUSE (Kernel Extension) [{}]", path)
            }
            FuseBackend::NativeNfsLoopback(path) => {
                format!(
                    "macOS Native NFS Loopback (`rclone nfsmount` via {}, Zero-Kext, Zero-Sudo, 100% SIP-Compliant)",
                    path
                )
            }
            FuseBackend::Unknown => {
                "Not detected (requires macOS `/sbin/mount_nfs`, FUSE-T, or macFUSE)".to_string()
            }
        }
    }
}

fn print_banner() {
    println!("========================================================");
    println!("  PodMesh macOS Native Drive Mount Utility v2.5.3");
    println!("  4 MiB BLAKE3 CAS + Kextless FUSE-T / Native NFS Mount");
    println!("  Target Node Class: macos-workstation (Apple Silicon & Intel)");
    println!("========================================================");
}

pub fn detect_fuse_backend_from_paths(
    fuset_candidates: &[&str],
    macfuse_path: &str,
    native_nfs_path: &str,
) -> FuseBackend {
    for candidate in fuset_candidates {
        if Path::new(candidate).exists() {
            return FuseBackend::FuseT((*candidate).to_string());
        }
    }
    if Path::new(macfuse_path).exists() {
        return FuseBackend::MacFuse(macfuse_path.to_string());
    }
    if Path::new(native_nfs_path).exists() {
        return FuseBackend::NativeNfsLoopback(native_nfs_path.to_string());
    }
    FuseBackend::Unknown
}

pub fn detect_fuse_backend() -> FuseBackend {
    let fuset_candidates = [
        "/Library/Application Support/fuse-t",
        "/opt/homebrew/lib/libfuse-t.dylib",
        "/usr/local/lib/libfuse-t.dylib",
        "/usr/local/bin/go-nfsv4",
        "/opt/homebrew/bin/go-nfsv4",
    ];
    detect_fuse_backend_from_paths(
        &fuset_candidates,
        "/Library/Filesystems/macfuse.fs",
        "/sbin/mount_nfs",
    )
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push('=');
    }
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn decode_chunked_body_bytes(raw_body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = raw_body;
    loop {
        let Some(crlf_pos) = find_subslice(rest, b"\r\n") else {
            return Err("truncated chunked HTTP response (missing chunk-size CRLF)".to_string());
        };
        let size_line = std::str::from_utf8(&rest[..crlf_pos])
            .map_err(|_| "invalid UTF-8 in chunk size header".to_string())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid hexadecimal chunk size '{}'", size_hex))?;
        let after_size = &rest[crlf_pos + 2..];
        if chunk_len == 0 {
            if after_size.starts_with(b"\r\n") || find_subslice(after_size, b"\r\n\r\n").is_some()
            {
                return Ok(out);
            }
            return Err(
                "truncated chunked HTTP response (missing terminating trailer blank line)"
                    .to_string(),
            );
        }
        let needed = chunk_len
            .checked_add(2)
            .ok_or_else(|| "chunk length overflow in chunked HTTP response".to_string())?;
        if after_size.len() < needed {
            return Err(format!(
                "truncated chunked HTTP response (expected {} chunk bytes + CRLF, got {})",
                chunk_len,
                after_size.len()
            ));
        }
        if &after_size[chunk_len..needed] != b"\r\n" {
            return Err("malformed chunked HTTP response (missing chunk data CRLF)".to_string());
        }
        out.extend_from_slice(&after_size[..chunk_len]);
        rest = &after_size[needed..];
    }
}

#[derive(Debug, Clone, PartialEq)]
enum StrictJson {
    Null,
    Bool(bool),
    UInt(u64),
    NumberOther,
    Str(String),
    Arr(Vec<StrictJson>),
    Obj(Vec<(String, StrictJson)>),
}

struct JsonCursor<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JsonCursor<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
            self.i += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<StrictJson, String> {
        if depth > 64 {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        let Some(&ch) = self.b.get(self.i) else {
            return Err("unexpected EOF in JSON value".to_string());
        };
        match ch {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(StrictJson::Str),
            b't' => {
                if self.b.get(self.i..self.i + 4) == Some(b"true") {
                    self.i += 4;
                    Ok(StrictJson::Bool(true))
                } else {
                    Err("invalid JSON literal".to_string())
                }
            }
            b'f' => {
                if self.b.get(self.i..self.i + 5) == Some(b"false") {
                    self.i += 5;
                    Ok(StrictJson::Bool(false))
                } else {
                    Err("invalid JSON literal".to_string())
                }
            }
            b'n' => {
                if self.b.get(self.i..self.i + 4) == Some(b"null") {
                    self.i += 4;
                    Ok(StrictJson::Null)
                } else {
                    Err("invalid JSON literal".to_string())
                }
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(format!("unexpected JSON byte 0x{:02x}", ch)),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.b.get(self.i) != Some(&b'"') {
            return Err("expected JSON string".to_string());
        }
        self.i += 1;
        let mut out = Vec::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            self.i += 1;
            match c {
                b'"' => {
                    return String::from_utf8(out)
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string());
                }
                b'\\' => {
                    let Some(&esc) = self.b.get(self.i) else {
                        return Err("truncated JSON string escape".to_string());
                    };
                    self.i += 1;
                    match esc {
                        b'"' | b'\\' | b'/' => out.push(esc),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let Some(hex) = self.b.get(self.i..self.i + 4) else {
                                return Err("truncated \\uXXXX escape in JSON".to_string());
                            };
                            let hex_s = std::str::from_utf8(hex)
                                .map_err(|_| "invalid hex in \\uXXXX".to_string())?;
                            let code = u16::from_str_radix(hex_s, 16)
                                .map_err(|_| "invalid hex digits in \\uXXXX".to_string())?;
                            self.i += 4;
                            let ch = char::from_u32(code as u32).unwrap_or('\u{FFFD}');
                            let mut ubuf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut ubuf).as_bytes());
                        }
                        _ => return Err("invalid JSON escape character".to_string()),
                    }
                }
                0x00..=0x1f => return Err("unescaped control character in JSON string".to_string()),
                other => out.push(other),
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<StrictJson, String> {
        let start = self.i;
        let mut negative = false;
        if self.b.get(self.i) == Some(&b'-') {
            negative = true;
            self.i += 1;
        }
        let digit_start = self.i;
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        if self.i == digit_start {
            return Err("invalid JSON number".to_string());
        }
        if self.i - digit_start > 1 && self.b[digit_start] == b'0' {
            return Err("leading zero in JSON number".to_string());
        }
        let mut is_float = false;
        if self.b.get(self.i) == Some(&b'.') {
            is_float = true;
            self.i += 1;
            let frac_start = self.i;
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.i == frac_start {
                return Err("truncated JSON fraction".to_string());
            }
        }
        if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
            is_float = true;
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            let exp_start = self.i;
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.i == exp_start {
                return Err("truncated JSON exponent".to_string());
            }
        }
        let s = std::str::from_utf8(&self.b[start..self.i])
            .map_err(|_| "invalid UTF-8 in JSON number".to_string())?;
        if !negative && !is_float {
            let n = s
                .parse::<u64>()
                .map_err(|_| "JSON integer overflow".to_string())?;
            Ok(StrictJson::UInt(n))
        } else {
            let _ = s
                .parse::<f64>()
                .map_err(|_| "invalid JSON number".to_string())?;
            Ok(StrictJson::NumberOther)
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<StrictJson, String> {
        self.i += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.b.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(StrictJson::Arr(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.b.get(self.i) {
                Some(b',') => {
                    self.i += 1;
                }
                Some(b']') => {
                    self.i += 1;
                    return Ok(StrictJson::Arr(items));
                }
                _ => return Err("unterminated JSON array".to_string()),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<StrictJson, String> {
        self.i += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(StrictJson::Obj(entries));
        }
        loop {
            self.skip_ws();
            let k = self.parse_string()?;
            self.skip_ws();
            if self.b.get(self.i) != Some(&b':') {
                return Err("expected ':' in JSON object".to_string());
            }
            self.i += 1;
            let v = self.parse_value(depth)?;
            entries.push((k, v));
            self.skip_ws();
            match self.b.get(self.i) {
                Some(b',') => {
                    self.i += 1;
                }
                Some(b'}') => {
                    self.i += 1;
                    return Ok(StrictJson::Obj(entries));
                }
                _ => return Err("unterminated JSON object".to_string()),
            }
        }
    }
}

fn parse_strict_json_document(input: &str) -> Result<StrictJson, String> {
    let mut cur = JsonCursor {
        b: input.as_bytes(),
        i: 0,
    };
    let val = cur.parse_value(0)?;
    cur.skip_ws();
    if cur.i != cur.b.len() {
        return Err("trailing garbage after JSON document".to_string());
    }
    Ok(val)
}

fn obj_get<'a>(entries: &'a [(String, StrictJson)], key: &str) -> Option<&'a StrictJson> {
    entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
}

pub fn vfs_stats_confirm_clean_drain(body: &str) -> Result<bool, String> {
    let doc = parse_strict_json_document(body)?;
    let StrictJson::Obj(top_entries) = doc else {
        return Err("top-level /vfs/stats payload is not a JSON object".to_string());
    };
    if let Some(err_val) = obj_get(&top_entries, "errors") {
        match err_val {
            StrictJson::UInt(0) => {}
            StrictJson::UInt(_) | StrictJson::NumberOther => return Ok(false),
            _ => return Err("invalid type for top-level errors field in /vfs/stats".to_string()),
        }
    }
    let Some(StrictJson::Obj(disk_cache)) = obj_get(&top_entries, "diskCache") else {
        return Err("missing or non-object diskCache in /vfs/stats payload".to_string());
    };
    let Some(&StrictJson::UInt(uploads_in_progress)) = obj_get(disk_cache, "uploadsInProgress")
    else {
        return Err(
            "missing or non-uint64 diskCache.uploadsInProgress in /vfs/stats".to_string(),
        );
    };
    let Some(&StrictJson::UInt(uploads_queued)) = obj_get(disk_cache, "uploadsQueued") else {
        return Err("missing or non-uint64 diskCache.uploadsQueued in /vfs/stats".to_string());
    };
    let Some(&StrictJson::UInt(errored_files)) = obj_get(disk_cache, "erroredFiles") else {
        return Err("missing or non-uint64 diskCache.erroredFiles in /vfs/stats".to_string());
    };
    if let Some(oos) = obj_get(disk_cache, "outOfSpace") {
        match oos {
            StrictJson::Bool(false) => {}
            StrictJson::Bool(true) => return Ok(false),
            _ => return Err("invalid type for diskCache.outOfSpace in /vfs/stats".to_string()),
        }
    }
    Ok(uploads_in_progress == 0 && uploads_queued == 0 && errored_files == 0)
}

pub fn http_request(
    method: &str,
    url: &str,
    basic_auth: Option<(&str, &str)>,
    timeout: Duration,
) -> Result<(u16, String), String> {
    let rest = url
        .trim()
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported URL scheme (expected http://): {}", url))?;
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{}", p)),
        None => (rest, "/".to_string()),
    };
    if method.contains(['\r', '\n'])
        || host_port.contains(['\r', '\n'])
        || path.contains(['\r', '\n'])
    {
        return Err("invalid CR/LF characters in HTTP request target".to_string());
    }
    let host_port_with_default = if host_port.starts_with('[') {
        if host_port.contains("]:") {
            host_port.to_string()
        } else {
            format!("{}:80", host_port)
        }
    } else if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{}:80", host_port)
    };
    let addr = host_port_with_default
        .to_socket_addrs()
        .map_err(|e| format!("unable to resolve {}: {}", host_port_with_default, e))?
        .next()
        .ok_or_else(|| format!("no socket address resolved for {}", host_port_with_default))?;

    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connection to {} failed: {}", addr, e))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("failed setting read timeout on {}: {}", addr, e))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("failed setting write timeout on {}: {}", addr, e))?;

    let auth_header = match basic_auth {
        Some((user, pass)) => {
            let token = base64_encode(format!("{}:{}", user, pass).as_bytes());
            format!("Authorization: Basic {}\r\n", token)
        }
        None => String::new(),
    };
    let req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: podmesh-macos-mount/2.5.3\r\nAccept: */*\r\n{}Content-Length: 0\r\nConnection: close\r\n\r\n",
        method, path, host_port, auth_header
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("failed sending HTTP request to {}: {}", addr, e))?;
    stream
        .flush()
        .map_err(|e| format!("failed flushing HTTP request to {}: {}", addr, e))?;

    const MAX_HTTP_RESPONSE_BYTES: usize = 256 * 1024;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > MAX_HTTP_RESPONSE_BYTES {
                    return Err(format!(
                        "HTTP response from {} exceeded {} byte safety cap",
                        addr, MAX_HTTP_RESPONSE_BYTES
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("failed reading HTTP response from {}: {}", addr, e)),
        }
    }

    let (head_bytes, raw_body_bytes) = if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
        (&buf[..pos], &buf[pos + 4..])
    } else if let Some(pos) = find_subslice(&buf, b"\n\n") {
        (&buf[..pos], &buf[pos + 2..])
    } else {
        return Err(format!(
            "incomplete HTTP response from {} (missing header terminator)",
            addr
        ));
    };

    let head = std::str::from_utf8(head_bytes)
        .map_err(|_| format!("non-UTF-8 HTTP response headers from {}", addr))?;
    let status_line = head.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line from {}: {}", addr, status_line))?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in head.lines().skip(1) {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
            is_chunked = true;
        } else if let Some(val) = lower.strip_prefix("content-length:") {
            let parsed = val.trim().parse::<usize>().map_err(|_| {
                format!(
                    "malformed Content-Length header from {}: {}",
                    addr,
                    line.trim()
                )
            })?;
            content_length = Some(parsed);
        }
    }

    let decoded_bytes = if is_chunked {
        decode_chunked_body_bytes(raw_body_bytes)?
    } else if let Some(expected_len) = content_length {
        if raw_body_bytes.len() < expected_len {
            return Err(format!(
                "truncated HTTP response body from {} (expected {} bytes per Content-Length, got {})",
                addr,
                expected_len,
                raw_body_bytes.len()
            ));
        }
        raw_body_bytes[..expected_len].to_vec()
    } else {
        raw_body_bytes.to_vec()
    };

    let decoded_body = String::from_utf8_lossy(&decoded_bytes).trim().to_string();
    Ok((code, decoded_body))
}

pub fn current_effective_uid() -> Result<u32, String> {
    static EUID: OnceLock<Result<u32, String>> = OnceLock::new();
    EUID.get_or_init(|| {
        let id_bin = if Path::new("/usr/bin/id").exists() {
            "/usr/bin/id"
        } else {
            "id"
        };
        let out = Command::new(id_bin)
            .arg("-u")
            .env("PATH", enriched_macos_path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| format!("unable to determine effective UID via `id -u`: {}", e))?;
        if !out.status.success() {
            return Err("`id -u` returned non-zero status while resolving effective UID".to_string());
        }
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u32>()
            .map_err(|e| format!("unable to parse effective UID from `id -u`: {}", e))
    })
    .clone()
}

pub fn validate_env_file_permissions(path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|e| format!("unable to stat credential file {}: {}", path.display(), e))?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "SECURITY VIOLATION: credential path {} is not a regular file (symlinks/special files rejected)",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        let mode = metadata.permissions().mode() & 0o7777;
        if (mode & !0o600) != 0 {
            return Err(format!(
                "SECURITY VIOLATION: credential file {} has insecure permissions {:04o}; must be 0600 or 0400 (no group/world/exec access)",
                path.display(),
                mode
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
    }
    Ok(())
}

pub fn read_secure_env_file(path: &Path) -> Result<String, String> {
    validate_env_file_permissions(path)?;
    fs::read_to_string(path)
        .map_err(|e| format!("failed to read credential file {}: {}", path.display(), e))
}

pub fn build_macos_keychain_args(
    access_key: &str,
    custom_keychain_path: Option<&str>,
) -> Vec<String> {
    let mut args = vec![
        "find-generic-password".to_string(),
        "-s".to_string(),
        KEYCHAIN_SERVICE.to_string(),
        "-a".to_string(),
        access_key.to_string(),
        "-w".to_string(),
    ];
    if let Some(kc_path) = custom_keychain_path {
        let trimmed = kc_path.trim();
        if !trimmed.is_empty() {
            args.push(trimmed.to_string());
        }
    }
    args
}

pub fn query_macos_keychain_secret(access_key: &str) -> Option<String> {
    if !Path::new("/usr/bin/security").exists() {
        return None;
    }
    let kc_env = env::var("PODMESH_KEYCHAIN_PATH").ok();
    let args = build_macos_keychain_args(access_key, kc_env.as_deref());
    let output = Command::new("/usr/bin/security")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let secret = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if secret.is_empty() {
        None
    } else {
        Some(secret)
    }
}

pub fn candidate_credential_paths() -> Vec<PathBuf> {
    let mut candidate_paths = Vec::new();
    if let Ok(custom) = env::var("PODMESH_CREDENTIALS_FILE") {
        if !custom.trim().is_empty() {
            candidate_paths.push(PathBuf::from(custom.trim()));
        }
    }
    if let Ok(home) = env::var("HOME") {
        candidate_paths.push(
            PathBuf::from(&home)
                .join(".config")
                .join("podmesh")
                .join("macos-mount.env"),
        );
        candidate_paths.push(PathBuf::from(&home).join(".meshfs").join("credentials.env"));
    }
    candidate_paths.push(PathBuf::from("/etc/podmesh/macos-mount.env"));
    candidate_paths.push(PathBuf::from(
        "/Library/Application Support/PodMesh/credentials.env",
    ));
    candidate_paths.push(PathBuf::from("/etc/podmesh/credentials.env"));
    candidate_paths
}

pub fn load_credentials() -> Result<(String, String), String> {
    let env_ak = env::var("MESHFS_ACCESS_KEY")
        .or_else(|_| env::var("PODMESH_S3_ACCESS_KEY"))
        .or_else(|_| env::var("MESHFS_S3_ACCESS_KEY"))
        .ok()
        .filter(|s| !s.trim().is_empty());
    let env_sk = env::var("MESHFS_SECRET_KEY")
        .or_else(|_| env::var("PODMESH_S3_SECRET_KEY"))
        .or_else(|_| env::var("MESHFS_S3_SECRET_KEY"))
        .ok()
        .filter(|s| !s.trim().is_empty());

    load_credentials_from_sources(env_ak, env_sk, &candidate_credential_paths(), true)
}

pub fn load_credentials_from_sources(
    env_ak: Option<String>,
    env_sk: Option<String>,
    candidate_paths: &[PathBuf],
    allow_keychain: bool,
) -> Result<(String, String), String> {
    if let (Some(ak), Some(sk)) = (&env_ak, &env_sk) {
        return Ok((ak.clone(), sk.clone()));
    }

    let mut discovered_ak = env_ak;
    let mut last_perm_error: Option<String> = None;

    for path in candidate_paths {
        if !path.exists() {
            continue;
        }
        match read_secure_env_file(path) {
            Ok(content) => {
                if let Some((a, s)) = parse_credentials_env(&content) {
                    return Ok((a, s));
                }
                if discovered_ak.is_none() {
                    discovered_ak = parse_access_key_only(&content);
                }
            }
            Err(perm_err) => {
                return Err(perm_err);
            }
        }
    }

    if let Some(err) = last_perm_error.take() {
        return Err(err);
    }

    if allow_keychain {
        if let Some(ref access_key) = discovered_ak {
            if let Some(keychain_sk) = query_macos_keychain_secret(access_key) {
                return Ok((access_key.clone(), keychain_sk));
            }
        }
    }

    Err(
        "FAIL-CLOSED: No valid S3 credentials found in environment variables, Keychain (`podmesh-macos-mount`), or 0600/0400 env files (`~/.config/podmesh/macos-mount.env`, `/etc/podmesh/macos-mount.env`). Refusing to start with default/fallback keys."
            .to_string(),
    )
}

pub fn generate_random_rc_token() -> String {
    let mut bytes = [0u8; 16];
    let mut filled = false;
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut bytes).is_ok() {
            filled = true;
        }
    }
    if !filled {
        let s1 = RandomState::new();
        let s2 = RandomState::new();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let mut h1 = s1.build_hasher();
        h1.write_u64(now);
        h1.write_u32(std::process::id());
        let v1 = h1.finish().to_le_bytes();

        let mut h2 = s2.build_hasher();
        h2.write_u64(now.wrapping_mul(6364136223846793005));
        let v2 = h2.finish().to_le_bytes();

        bytes[..8].copy_from_slice(&v1);
        bytes[8..].copy_from_slice(&v2);
    }
    let mut hex = String::with_capacity(32);
    for b in &bytes {
        hex.push_str(&format!("{:02x}", b));
    }
    hex
}

pub fn rc_token_file_path() -> PathBuf {
    if let Ok(custom) = env::var("PODMESH_RC_TOKEN_FILE") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom.trim());
        }
    }
    let euid = current_effective_uid().unwrap_or(u32::MAX);
    if euid == 0 {
        if Path::new("/var/run").is_dir() {
            return PathBuf::from("/var/run/podmesh-macos-rc.token");
        }
        return PathBuf::from("/tmp/podmesh-macos-rc-0.token");
    }
    if let Ok(home) = env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home)
                .join(".config")
                .join("podmesh")
                .join("rc-macos.token");
        }
    }
    if euid != u32::MAX {
        PathBuf::from(format!("/tmp/podmesh-macos-rc-{}.token", euid))
    } else {
        PathBuf::from("/tmp/podmesh-macos-rc.token")
    }
}

pub fn read_existing_rc_token_file_for_uid(
    path: &Path,
    expected_uid: u32,
) -> Result<Option<String>, String> {
    let sym_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "unable to stat RC token file {}: {}",
                path.display(),
                e
            ));
        }
    };
    if !sym_meta.file_type().is_file() {
        return Err(format!(
            "SECURITY VIOLATION: RC token path {} is not a regular file (symlinks/special files rejected)",
            path.display()
        ));
    }

    let mut file = File::open(path)
        .map_err(|e| format!("unable to open RC token file {}: {}", path.display(), e))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("unable to fstat RC token file {}: {}", path.display(), e))?;
    if !meta.is_file() {
        return Err(format!(
            "SECURITY VIOLATION: opened RC token descriptor {} is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        let owner_uid = meta.uid();
        if owner_uid != expected_uid {
            return Err(format!(
                "SECURITY VIOLATION: RC token file {} is owned by UID {} instead of effective UID {}",
                path.display(),
                owner_uid,
                expected_uid
            ));
        }
        let mode = meta.permissions().mode() & 0o7777;
        if mode > 0o600 || (mode & !0o600) != 0 {
            return Err(format!(
                "SECURITY VIOLATION: RC token file {} has insecure permissions {:04o}; must be <= 0600 (0600 or 0400, no group/world/exec access)",
                path.display(),
                mode
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = expected_uid;
    }

    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|e| format!("failed reading RC token file {}: {}", path.display(), e))?;
    let trimmed = content.trim().to_string();
    if trimmed.len() < 16 {
        return Err(format!(
            "SECURITY VIOLATION: RC token file {} contains truncated/invalid token (< 16 chars)",
            path.display()
        ));
    }
    Ok(Some(trimmed))
}

pub fn write_rc_token_atomically(path: &Path, token: &str) -> Result<(), String> {
    let trimmed = token.trim();
    if trimmed.len() < 16 {
        return Err("refusing to write RC token shorter than 16 characters".to_string());
    }
    if let Ok(sym_meta) = fs::symlink_metadata(path) {
        if sym_meta.file_type().is_symlink() {
            return Err(format!(
                "SECURITY VIOLATION: refusing to overwrite symlink at RC token path {}",
                path.display()
            ));
        }
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("/tmp"));
    if !parent.as_os_str().is_empty() && !parent.exists() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed creating RC token parent directory {}: {}",
                parent.display(),
                e
            )
        })?;
        #[cfg(unix)]
        {
            if parent.ends_with("podmesh") {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("rc-macos.token");
    let nonce = generate_random_rc_token();
    let tmp_path = parent.join(format!(
        ".{}.tmp.{}.{}",
        file_name,
        std::process::id(),
        &nonce[..16]
    ));

    #[cfg(unix)]
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| {
                format!(
                    "failed atomically creating 0600 temp RC token {}: {}",
                    tmp_path.display(),
                    e
                )
            })?;
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed enforcing 0600 permissions on {}: {}",
                tmp_path.display(),
                e
            ));
        }
        if let Err(e) = file.write_all(trimmed.as_bytes()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed writing RC token to {}: {}",
                tmp_path.display(),
                e
            ));
        }
        let _ = file.sync_all();
    }
    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("failed creating temp RC token {}: {}", tmp_path.display(), e))?;
        file.write_all(trimmed.as_bytes())
            .map_err(|e| format!("failed writing temp RC token {}: {}", tmp_path.display(), e))?;
        let _ = file.sync_all();
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed atomically renaming {} -> {}: {}",
            tmp_path.display(),
            path.display(),
            e
        ));
    }
    Ok(())
}

pub fn load_existing_rc_pass() -> Result<Option<String>, String> {
    if let Ok(pass) = env::var("RCLONE_RC_PASS").or_else(|_| env::var("PODMESH_RC_PASS")) {
        if !pass.trim().is_empty() {
            return Ok(Some(pass.trim().to_string()));
        }
    }
    for path in candidate_credential_paths() {
        if path.exists() {
            let content = read_secure_env_file(&path)?;
            for line in content.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
                if let Some((k, v)) = line.split_once('=') {
                    let k = k.trim();
                    if k == "RCLONE_RC_PASS" || k == "PODMESH_RC_PASS" {
                        let v = v.trim().trim_matches('"').trim_matches('\'').to_string();
                        if !v.is_empty() {
                            return Ok(Some(v));
                        }
                    }
                }
            }
        }
    }
    if let Some(kc_rc) = query_macos_keychain_secret("rclone-rc") {
        return Ok(Some(kc_rc));
    }

    let euid = current_effective_uid()?;
    let token_path = rc_token_file_path();
    read_existing_rc_token_file_for_uid(&token_path, euid)
}

pub fn load_or_create_rc_pass() -> Result<String, String> {
    if let Some(existing) = load_existing_rc_pass()? {
        return Ok(existing);
    }
    let token = generate_random_rc_token();
    let token_path = rc_token_file_path();
    write_rc_token_atomically(&token_path, &token)?;
    Ok(token)
}

pub fn parse_access_key_only(content: &str) -> Option<String> {
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            if k == "MESHFS_ACCESS_KEY"
                || k == "MESHFS_S3_ACCESS_KEY"
                || k == "PODMESH_S3_ACCESS_KEY"
                || k == "AWS_ACCESS_KEY_ID"
            {
                let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                if !val.is_empty() {
                    return Some(val);
                }
            }
        }
    }
    None
}

pub fn parse_credentials_env(content: &str) -> Option<(String, String)> {
    let mut ak = None;
    let mut sk = None;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            let v = v.trim().trim_matches('"').trim_matches('\'').to_string();
            if k == "MESHFS_ACCESS_KEY"
                || k == "MESHFS_S3_ACCESS_KEY"
                || k == "PODMESH_S3_ACCESS_KEY"
                || k == "AWS_ACCESS_KEY_ID"
            {
                ak = Some(v);
            } else if k == "MESHFS_SECRET_KEY"
                || k == "MESHFS_S3_SECRET_KEY"
                || k == "PODMESH_S3_SECRET_KEY"
                || k == "AWS_SECRET_ACCESS_KEY"
            {
                sk = Some(v);
            }
        }
    }
    match (ak, sk) {
        (Some(a), Some(s)) if !a.is_empty() && !s.is_empty() => Some((a, s)),
        _ => None,
    }
}

pub fn mountpoint_slug(mountpoint: &str) -> String {
    let trimmed = mountpoint.trim();
    let mut slug = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let clean = slug.trim_matches('-').to_string();
    if clean.is_empty() {
        "meshfs".to_string()
    } else {
        clean
    }
}

pub fn stop_sentinel_path(mountpoint: &str) -> PathBuf {
    let slug = mountpoint_slug(mountpoint);
    PathBuf::from("/tmp").join(format!("podmesh-unmount-{}.stop", slug))
}

fn clear_stop_sentinel(mountpoint: &str) {
    let _ = fs::remove_file(stop_sentinel_path(mountpoint));
}

fn is_stop_requested(mountpoint: &str) -> bool {
    stop_sentinel_path(mountpoint).exists()
}

pub fn default_mountpoint(is_global: bool) -> String {
    if let Ok(mp) = env::var("PODMESH_MOUNTPOINT").or_else(|_| env::var("MESHFS_MOUNTPOINT")) {
        if !mp.trim().is_empty() {
            return mp;
        }
    }
    if is_global {
        "/Volumes/MeshFS".to_string()
    } else if let Ok(home) = env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home)
                .join("MeshFS")
                .to_string_lossy()
                .to_string();
        }
        "/Volumes/MeshFS".to_string()
    } else {
        "/Volumes/MeshFS".to_string()
    }
}

pub fn default_endpoint() -> String {
    env::var("PODMESH_S3_ENDPOINT")
        .or_else(|_| env::var("MESHFS_S3_ENDPOINT"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:9000".to_string())
}

pub fn default_bucket() -> String {
    env::var("PODMESH_S3_BUCKET")
        .or_else(|_| env::var("MESHFS_S3_BUCKET"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "meshfs-default".to_string())
}

pub fn default_vfs_cache_max_size() -> String {
    env::var("PODMESH_VFS_CACHE_MAX_SIZE")
        .or_else(|_| env::var("MESHFS_VFS_CACHE_MAX_SIZE"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_VFS_CACHE_MAX_SIZE.to_string())
}

pub fn enriched_macos_path() -> String {
    let required = [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
    ];
    let current = env::var("PATH").unwrap_or_default();
    let mut parts: Vec<String> = current
        .split(':')
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    for req in required {
        if !parts.iter().any(|p| p == req) {
            parts.push(req.to_string());
        }
    }
    parts.join(":")
}

pub fn go_tags_line_has_cmount(line: &str) -> bool {
    let trimmed = line.trim();
    let normalized = trimmed
        .strip_prefix('-')
        .map(str::trim)
        .unwrap_or(trimmed);
    let Some(rest) = normalized.strip_prefix("go/tags:") else {
        return false;
    };
    rest.split(|c: char| c.is_whitespace() || c == ',' || c == ':')
        .filter(|tok| !tok.is_empty())
        .any(|tok| tok == "cmount")
}

pub fn parse_rclone_version_supports_cmount(version_output: &str) -> bool {
    if version_output.trim().is_empty() {
        return false;
    }
    let mut is_darwin = false;
    let mut has_go_tags_cmount = false;
    for raw_line in version_output.lines() {
        let line = raw_line
            .trim()
            .strip_prefix('-')
            .map(str::trim)
            .unwrap_or_else(|| raw_line.trim());
        if let Some(os_val) = line.strip_prefix("os/type:") {
            if os_val.trim().eq_ignore_ascii_case("darwin") {
                is_darwin = true;
            }
        } else if go_tags_line_has_cmount(raw_line) {
            has_go_tags_cmount = true;
        }
    }
    if is_darwin {
        // On macOS, Homebrew rclone builds with `go/tags: none` and disables `rclone mount`,
        // requiring `rclone nfsmount` unless an upstream `cmount`-tagged build is installed.
        has_go_tags_cmount
    } else {
        true
    }
}

pub fn rclone_supports_cmount(rclone_bin: &str) -> bool {
    let out = Command::new(rclone_bin)
        .arg("version")
        .env("PATH", enriched_macos_path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout);
            parse_rclone_version_supports_cmount(&text)
        }
        _ => false,
    }
}

pub fn resolve_rclone_mount_subcommand(
    backend: &FuseBackend,
    rclone_cmount_supported: bool,
) -> &'static str {
    match backend {
        FuseBackend::NativeNfsLoopback(_) => "nfsmount",
        FuseBackend::FuseT(_) | FuseBackend::MacFuse(_) => {
            if rclone_cmount_supported {
                "mount"
            } else {
                "nfsmount"
            }
        }
        FuseBackend::Unknown => "mount",
    }
}

pub fn build_rclone_args(
    mountpoint: &str,
    endpoint: &str,
    bucket: &str,
    is_global: bool,
) -> Vec<String> {
    build_rclone_args_with_cache(
        mountpoint,
        endpoint,
        bucket,
        is_global,
        &default_vfs_cache_max_size(),
    )
}

pub fn build_rclone_args_with_cache(
    mountpoint: &str,
    endpoint: &str,
    bucket: &str,
    is_global: bool,
    vfs_cache_max_size: &str,
) -> Vec<String> {
    let backend = detect_fuse_backend();
    build_rclone_args_for_backend(
        mountpoint,
        endpoint,
        bucket,
        is_global,
        vfs_cache_max_size,
        &backend,
        true,
    )
}

pub fn build_rclone_args_for_backend(
    mountpoint: &str,
    endpoint: &str,
    bucket: &str,
    is_global: bool,
    vfs_cache_max_size: &str,
    backend: &FuseBackend,
    rclone_cmount_supported: bool,
) -> Vec<String> {
    // SECURITY INVARIANT: S3 credentials and RC passwords are passed exclusively via
    // environment variables (RCLONE_S3_ACCESS_KEY_ID, RCLONE_S3_SECRET_ACCESS_KEY, and
    // RCLONE_RC_PASS) to prevent secret exposure in process command-line arguments
    // (`ps aux` / `sysctl kern.procargs2` on macOS).
    let max_size = if vfs_cache_max_size.trim().is_empty() {
        DEFAULT_VFS_CACHE_MAX_SIZE
    } else {
        vfs_cache_max_size.trim()
    };
    let subcmd = resolve_rclone_mount_subcommand(backend, rclone_cmount_supported);
    let mut args = vec![
        subcmd.to_string(),
        format!(":s3:{}", bucket),
        mountpoint.to_string(),
        "--s3-provider=Other".to_string(),
        format!("--s3-endpoint={}", endpoint),
        "--s3-force-path-style=true".to_string(),
        "--s3-no-check-bucket".to_string(),
        "--s3-chunk-size=8M".to_string(),
        "--s3-upload-concurrency=2".to_string(),
        "--bwlimit=60M".to_string(),
        "--vfs-cache-mode=full".to_string(),
        format!("--vfs-cache-max-size={}", max_size),
        "--vfs-write-back=1s".to_string(),
        "--local-unicode-normalization".to_string(),
        "--no-unicode-normalization=false".to_string(),
        "--volname=MeshFS-CAS".to_string(),
        "--noappledouble".to_string(),
        "--noapplexattr".to_string(),
        "--rc".to_string(),
        format!("--rc-addr={}", RC_ADDR),
        format!("--rc-user={}", RC_USER),
    ];
    if is_global {
        args.push("-o".to_string());
        args.push("allow_other".to_string());
        args.push("-o".to_string());
        args.push("volname=MeshFS-CAS".to_string());
    }
    args
}

pub fn format_stranded_cache_receipt(
    mountpoint: &str,
    reason: &str,
    last_stats: &str,
    timestamp_secs: u64,
) -> String {
    let escaped_mp = json_escape(mountpoint);
    let escaped_reason = json_escape(reason);
    let escaped_stats = json_escape(last_stats);
    format!(
        "{{\n  \"schema\": \"podmesh.macos.stranded-cache.v1\",\n  \"version\": \"2.5.3\",\n  \"timestamp_unix\": {},\n  \"mountpoint\": \"{}\",\n  \"status\": \"STRANDED_DIRTY_EXTENTS_PRESERVED\",\n  \"destructive_cache_wipe_refused\": true,\n  \"reason\": \"{}\",\n  \"last_vfs_stats\": \"{}\"\n}}\n",
        timestamp_secs, escaped_mp, escaped_reason, escaped_stats
    )
}

pub fn write_stranded_cache_receipt(mountpoint: &str, reason: &str, last_stats: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let payload = format_stranded_cache_receipt(mountpoint, reason, last_stats, ts);
    let path = PathBuf::from(STRANDED_CACHE_RECEIPT_PATH);
    let _ = fs::write(&path, payload);
    path
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

pub fn find_rclone_bin() -> &'static str {
    let candidates = [
        "/Library/Application Support/PodMesh/bin/rclone",
        "/opt/homebrew/bin/rclone",
        "/usr/local/bin/rclone",
    ];
    for candidate in candidates {
        if Path::new(candidate).exists() {
            return candidate;
        }
    }
    "rclone"
}

pub fn find_self_bin() -> String {
    if let Ok(exe) = env::current_exe() {
        if exe.exists() {
            return exe.to_string_lossy().to_string();
        }
    }
    let candidates = [
        "/Library/Application Support/PodMesh/bin/podmesh-macos-mount",
        "/opt/homebrew/bin/podmesh-macos-mount",
        "/usr/local/bin/podmesh-macos-mount",
    ];
    for candidate in candidates {
        if Path::new(candidate).exists() {
            return candidate.to_string();
        }
    }
    "/usr/local/bin/podmesh-macos-mount".to_string()
}

pub fn normalize_mount_path(mountpoint: &str) -> String {
    let trimmed = mountpoint.trim();
    if trimmed == "/" {
        return "/".to_string();
    }
    let stripped = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        "/".to_string()
    } else {
        stripped.to_string()
    }
}

pub fn candidate_mount_paths(mountpoint: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    let raw_norm = normalize_mount_path(mountpoint);
    if !raw_norm.is_empty() {
        candidates.push(raw_norm.clone());
    }
    let p = Path::new(&raw_norm);
    if let (Some(parent), Some(name)) = (p.parent(), p.file_name()) {
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            let joined = normalize_mount_path(&canon_parent.join(name).to_string_lossy());
            if !candidates.contains(&joined) {
                candidates.push(joined);
            }
        }
    }
    if let Some(rest) = raw_norm.strip_prefix("/tmp/") {
        let priv_tmp = format!("/private/tmp/{}", rest);
        if !candidates.contains(&priv_tmp) {
            candidates.push(priv_tmp);
        }
    } else if let Some(rest) = raw_norm.strip_prefix("/var/") {
        let priv_var = format!("/private/var/{}", rest);
        if !candidates.contains(&priv_var) {
            candidates.push(priv_var);
        }
    }
    candidates
}

pub fn find_mount_table_entry<'a>(
    mount_output: &'a str,
    candidates: &[String],
) -> Option<&'a str> {
    for line in mount_output.lines() {
        for cand in candidates {
            if line.contains(&format!(" on {} (", cand))
                || line.contains(&format!(" on {} type ", cand))
            {
                return Some(line);
            }
        }
    }
    None
}

pub fn mount_table_contains_path(mount_output: &str, candidates: &[String]) -> bool {
    find_mount_table_entry(mount_output, candidates).is_some()
}

pub fn verify_mountpoint_detached_in_table(
    mountpoint: &str,
    mount_table_output: &str,
) -> Result<(), String> {
    let candidates = candidate_mount_paths(mountpoint);
    if mount_table_contains_path(mount_table_output, &candidates) {
        Err(format!(
            "mountpoint {} is still mounted in system mount table (volume busy or detach refused)",
            mountpoint
        ))
    } else {
        Ok(())
    }
}

pub fn read_system_mount_table() -> Result<String, String> {
    let mount_bin = if Path::new("/sbin/mount").exists() {
        "/sbin/mount"
    } else if Path::new("/bin/mount").exists() {
        "/bin/mount"
    } else {
        "mount"
    };
    let out = Command::new(mount_bin)
        .env("PATH", enriched_macos_path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("unable to query system mount table via {}: {}", mount_bin, e))?;
    if !out.status.success() {
        return Err(format!(
            "{} exited with non-zero status: {}",
            mount_bin,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub fn is_path_mounted(mountpoint: &str) -> Result<bool, String> {
    let table = read_system_mount_table()?;
    let candidates = candidate_mount_paths(mountpoint);
    Ok(mount_table_contains_path(&table, &candidates))
}

pub fn is_nfs_mount_active(mountpoint: &str) -> bool {
    let Ok(table) = read_system_mount_table() else {
        return false;
    };
    let candidates = candidate_mount_paths(mountpoint);
    match find_mount_table_entry(&table, &candidates) {
        Some(entry) => entry.contains("(nfs,") || entry.contains("(nfs)") || entry.contains(" type nfs"),
        None => false,
    }
}

pub fn detach_macos_mountpoint(mountpoint: &str) -> Result<(), String> {
    if !is_path_mounted(mountpoint)? {
        return Ok(());
    }

    let norm_mp = normalize_mount_path(mountpoint);
    let umount_bin = if Path::new("/sbin/umount").exists() {
        "/sbin/umount"
    } else {
        "umount"
    };
    let diskutil_bin = if Path::new("/usr/sbin/diskutil").exists() {
        "/usr/sbin/diskutil"
    } else {
        "diskutil"
    };

    let umount_ok = Command::new(umount_bin)
        .args([&norm_mp])
        .env("PATH", enriched_macos_path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if !umount_ok || is_path_mounted(&norm_mp).unwrap_or(true) {
        let _ = Command::new(diskutil_bin)
            .args(["unmount", &norm_mp])
            .env("PATH", enriched_macos_path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    for attempt in 0..10 {
        let table = read_system_mount_table()?;
        if verify_mountpoint_detached_in_table(&norm_mp, &table).is_ok() {
            return Ok(());
        }
        if attempt < 9 {
            thread::sleep(Duration::from_millis(100));
        }
    }

    let final_table = read_system_mount_table()?;
    verify_mountpoint_detached_in_table(&norm_mp, &final_table)
}

pub fn xml_escape(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

pub fn generate_launchd_plist(
    self_bin: &str,
    mountpoint: &str,
    endpoint: &str,
    bucket: &str,
    log_dir: &str,
    is_global: bool,
) -> String {
    // SECURITY INVARIANT: Never embed AWS_SECRET_ACCESS_KEY or MESHFS_SECRET_KEY in
    // LaunchAgent / LaunchDaemon plist XML (world-readable in /Library/LaunchDaemons).
    // Secrets are retrieved at runtime by `podmesh-macos-mount` via macOS Keychain
    // (`security find-generic-password -s podmesh-macos-mount`) or 0600/0400 env files
    // (`/etc/podmesh/macos-mount.env` or `~/.config/podmesh/macos-mount.env`).
    let bin_esc = xml_escape(self_bin);
    let mp_esc = xml_escape(mountpoint);
    let ep_esc = xml_escape(endpoint);
    let bkt_esc = xml_escape(bucket);
    let stdout_esc = xml_escape(&format!(
        "{}/podmesh-mount.log",
        log_dir.trim_end_matches('/')
    ));
    let stderr_esc = xml_escape(&format!(
        "{}/podmesh-mount.err",
        log_dir.trim_end_matches('/')
    ));
    let global_arg = if is_global {
        "\n        <string>--global</string>"
    } else {
        ""
    };

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin}</string>
        <string>supervise</string>
        <string>{mp}</string>
        <string>{ep}</string>
        <string>{bkt}</string>{global}
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>StandardOutPath</key>
    <string>{stdout}</string>
    <key>StandardErrorPath</key>
    <string>{stderr}</string>
</dict>
</plist>
"#,
        label = LAUNCHD_LABEL,
        bin = bin_esc,
        mp = mp_esc,
        ep = ep_esc,
        bkt = bkt_esc,
        global = global_arg,
        stdout = stdout_esc,
        stderr = stderr_esc,
    )
}

fn parse_positional_or_flag_args(
    args: &[String],
    is_global: bool,
) -> (String, String, String, String) {
    let mut positional = Vec::new();
    let mut flag_ep = None;
    let mut flag_bkt = None;
    let mut flag_cache_max = None;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" | "-e" => {
                if let Some(val) = args.get(i + 1) {
                    flag_ep = Some(val.clone());
                    i += 2;
                    continue;
                }
            }
            "--volume" | "--bucket" | "-b" => {
                if let Some(val) = args.get(i + 1) {
                    flag_bkt = Some(val.clone());
                    i += 2;
                    continue;
                }
            }
            "--vfs-cache-max-size" => {
                if let Some(val) = args.get(i + 1) {
                    flag_cache_max = Some(val.clone());
                    i += 2;
                    continue;
                }
            }
            val if val.starts_with("--endpoint=") => {
                flag_ep = Some(val.trim_start_matches("--endpoint=").to_string());
                i += 1;
                continue;
            }
            val if val.starts_with("--volume=") => {
                flag_bkt = Some(val.trim_start_matches("--volume=").to_string());
                i += 1;
                continue;
            }
            val if val.starts_with("--bucket=") => {
                flag_bkt = Some(val.trim_start_matches("--bucket=").to_string());
                i += 1;
                continue;
            }
            val if val.starts_with("--vfs-cache-max-size=") => {
                flag_cache_max = Some(
                    val.trim_start_matches("--vfs-cache-max-size=")
                        .to_string(),
                );
                i += 1;
                continue;
            }
            val => {
                positional.push(val.to_string());
            }
        }
        i += 1;
    }

    let mountpoint = positional
        .first()
        .cloned()
        .unwrap_or_else(|| default_mountpoint(is_global));
    let endpoint = flag_ep
        .or_else(|| positional.get(1).cloned())
        .unwrap_or_else(default_endpoint);
    let bucket = flag_bkt
        .or_else(|| positional.get(2).cloned())
        .unwrap_or_else(default_bucket);
    let cache_max = flag_cache_max.unwrap_or_else(default_vfs_cache_max_size);

    (mountpoint, endpoint, bucket, cache_max)
}

fn print_help() {
    print_banner();
    println!(
        "Usage: podmesh-macos-mount <COMMAND> [MOUNTPOINT] [ENDPOINT] [BUCKET] [--vfs-cache-max-size 10G] [--global|-g]"
    );
    println!();
    println!("Execution Postures on macOS (macos-workstation):");
    println!("  1. Pure Userland (Default & Recommended):");
    println!("     Mounts to ~/MeshFS via FUSE-T or macOS Native NFS Loopback (`rclone nfsmount`");
    println!("     over `/sbin/mount_nfs` — 100% SIP-compliant, zero `.kext`, zero `sudo`) and");
    println!("     registers a user LaunchAgent at ~/Library/LaunchAgents/pro.xavdp.podmesh-mount.plist.");
    println!("  2. Global System Mode (--global / -g / install-global):");
    println!("     Mounts to /Volumes/MeshFS with `-o allow_other` and `--volname=MeshFS-CAS`,");
    println!("     registering `/Library/LaunchDaemons/pro.xavdp.podmesh-mount.plist` so GUI");
    println!("     Finder sessions and headless SSH/AI-agent sessions access /Volumes/MeshFS");
    println!("     simultaneously.");
    println!();
    println!("Security & Resilience Guarantees (v2.5.3):");
    println!("  - Fail-closed credential loading (zero hardcoded fallback keys).");
    println!("  - Strict 0600/0400 permission enforcement on credential env files.");
    println!("  - Independent CSPRNG 128-bit `RCLONE_RC_PASS` token (zero secret slicing).");
    println!("  - Bounded VFS cache (`--vfs-cache-max-size=10G`) & `--local-unicode-normalization`.");
    println!("  - Stranded cache receipt (`/tmp/podmesh-macos-stranded-cache.json`) on drain timeout.");
    println!();
    println!("Commands:");
    println!("  mount [MOUNTPOINT] [ENDPOINT] [BUCKET]            Foreground FUSE-T / Native NFS mount");
    println!("  daemon [MOUNTPOINT] [ENDPOINT] [BUCKET]           Background supervised mount");
    println!("  supervise [MOUNTPOINT] [ENDPOINT] [BUCKET]        Internal watchdog loop (3s backoff)");
    println!("  unmount [MOUNTPOINT]                              Drain VFS cache & gracefully unmount");
    println!("  install-userland [MOUNTPOINT] [ENDPOINT] [BUCKET] Install & load user LaunchAgent");
    println!("  install-global [MOUNTPOINT] [ENDPOINT] [BUCKET]   Install & load system LaunchDaemon");
    println!("  uninstall                                         Unload & remove LaunchAgent/Daemon");
    println!("  status [ENDPOINT]                                 Verify Gateway & VFS RC health");
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().collect();
    let is_global = raw_args
        .iter()
        .any(|a| a == "--global" || a == "-g" || a == "--global-admin");
    let args: Vec<String> = raw_args
        .into_iter()
        .filter(|a| a != "--global" && a != "-g" && a != "--global-admin")
        .collect();

    if args.len() < 2 || args[1] == "--help" || args[1] == "-h" || args[1] == "help" {
        print_help();
        return ExitCode::SUCCESS;
    }

    if args[1] == "--version" || args[1] == "-V" {
        println!("podmesh-macos-mount 2.5.3");
        return ExitCode::SUCCESS;
    }

    let cmd = args[1].as_str();
    match cmd {
        "mount" | "daemon" | "supervise" => {
            let (mountpoint, endpoint, bucket, cache_max) =
                parse_positional_or_flag_args(&args, is_global);
            let (access_key, secret_key) = match load_credentials() {
                Ok(creds) => creds,
                Err(err) => {
                    eprintln!("[-] {}", err);
                    return ExitCode::from(1);
                }
            };
            let rc_pass = match load_or_create_rc_pass() {
                Ok(token) => token,
                Err(err) => {
                    eprintln!("[-] {}", err);
                    return ExitCode::from(1);
                }
            };

            clear_stop_sentinel(&mountpoint);
            let _ = fs::create_dir_all(&mountpoint);

            let backend = detect_fuse_backend();
            let enriched_path = enriched_macos_path();

            if cmd == "daemon" {
                print_banner();
                println!(
                    "Execution Posture   : {}",
                    if is_global {
                        "GLOBAL SYSTEM MODE (/Volumes/MeshFS with -o allow_other)"
                    } else {
                        "PURE USERLAND (User session, kextless zero-sudo loopback)"
                    }
                );
                println!("Mount Backend       : {}", backend.description());
                println!("Target Mountpoint   : {}", mountpoint);
                println!("MeshFS Gateway URL  : {}", endpoint);
                println!("Storage Bucket      : {}", bucket);
                println!("VFS Cache Ceiling   : {}", cache_max);

                let self_bin = find_self_bin();
                let mut sup_args = vec![
                    "supervise".to_string(),
                    mountpoint.clone(),
                    endpoint.clone(),
                    bucket.clone(),
                    format!("--vfs-cache-max-size={}", cache_max),
                ];
                if is_global {
                    sup_args.push("--global".to_string());
                }

                let mut command = Command::new(&self_bin);
                command
                    .args(&sup_args)
                    .env("PATH", &enriched_path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());

                match command.spawn() {
                    Ok(child) => {
                        println!(
                            "[+] MeshFS Mount Supervisor ({}) spawned in background (PID: {})",
                            mountpoint,
                            child.id()
                        );
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("[-] Failed to spawn background supervisor: {}", e);
                        return ExitCode::from(1);
                    }
                }
            }

            let rclone_bin = find_rclone_bin();
            let cmount_supported = rclone_supports_cmount(rclone_bin);
            let rclone_args = build_rclone_args_for_backend(
                &mountpoint,
                &endpoint,
                &bucket,
                is_global,
                &cache_max,
                &backend,
                cmount_supported,
            );

            if cmd == "mount" {
                print_banner();
                println!("Mount Backend       : {}", backend.description());
                println!("rclone Subcommand   : rclone {}", rclone_args[0]);
                println!("Target Mountpoint   : {}", mountpoint);
                println!("MeshFS Gateway URL  : {}", endpoint);
                println!("Storage Bucket      : {}", bucket);
                println!("VFS Cache Ceiling   : {}", cache_max);
                println!(
                    "Mount Visibility    : {}",
                    if is_global {
                        "GLOBAL (-o allow_other, Finder + SSH concurrent)"
                    } else {
                        "USERLAND (Current user session)"
                    }
                );
                match Command::new(rclone_bin)
                    .args(&rclone_args)
                    .env("PATH", &enriched_path)
                    .env("RCLONE_S3_ACCESS_KEY_ID", &access_key)
                    .env("RCLONE_S3_SECRET_ACCESS_KEY", &secret_key)
                    .env("RCLONE_RC_PASS", &rc_pass)
                    .status()
                {
                    Ok(s) => {
                        println!("[+] Mount process exited with status: {}", s);
                        if s.success() {
                            ExitCode::SUCCESS
                        } else {
                            ExitCode::from(1)
                        }
                    }
                    Err(e) => {
                        eprintln!("[-] macOS mount / rclone driver execution error: {}", e);
                        ExitCode::from(1)
                    }
                }
            } else {
                // "supervise": watchdog loop restarting rclone if it exits unless stop sentinel exists
                loop {
                    if is_stop_requested(&mountpoint) {
                        clear_stop_sentinel(&mountpoint);
                        break;
                    }
                    let _ = fs::create_dir_all(&mountpoint);
                    let mut child_cmd = Command::new(rclone_bin);
                    child_cmd
                        .args(&rclone_args)
                        .env("PATH", &enriched_path)
                        .env("RCLONE_S3_ACCESS_KEY_ID", &access_key)
                        .env("RCLONE_S3_SECRET_ACCESS_KEY", &secret_key)
                        .env("RCLONE_RC_PASS", &rc_pass)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null());

                    let _ = child_cmd.status();
                    if is_stop_requested(&mountpoint) {
                        clear_stop_sentinel(&mountpoint);
                        break;
                    }
                    thread::sleep(Duration::from_secs(3));
                }
                ExitCode::SUCCESS
            }
        }
        "unmount" => {
            print_banner();
            let mountpoint = args
                .get(2)
                .cloned()
                .unwrap_or_else(|| default_mountpoint(is_global));
            let stats_url = format!("http://{}/vfs/stats", RC_ADDR);
            let quit_url = format!("http://{}/core/quit", RC_ADDR);

            let rc_pass_opt = match load_existing_rc_pass() {
                Ok(opt) => opt,
                Err(err) => {
                    eprintln!("[-] {}", err);
                    return ExitCode::from(1);
                }
            };

            println!("[*] Preparing graceful unmount of {}...", mountpoint);
            let sentinel = stop_sentinel_path(&mountpoint);
            let _ = fs::write(&sentinel, b"stop");

            if let Some(ref rc_pass) = rc_pass_opt {
                println!(
                    "[*] Checking and draining VFS writeback cache ({}/vfs/stats)...",
                    RC_ADDR
                );
                let force_unmount = args.iter().any(|a| a == "--force");
                let mut drain_timed_out = false;
                let mut last_body = String::new();
                for i in 1..=30 {
                    match http_request(
                        "POST",
                        &stats_url,
                        Some((RC_USER, rc_pass)),
                        Duration::from_secs(2),
                    ) {
                        Ok((200, body)) => {
                            last_body = body.clone();
                            match vfs_stats_confirm_clean_drain(&body) {
                                Ok(true) => {
                                    println!(
                                        "[+] VFS writeback cache synchronized (0 pending uploads)."
                                    );
                                    break;
                                }
                                Ok(false) => {
                                    if i == 30 {
                                        drain_timed_out = true;
                                    } else {
                                        println!(
                                            "    Waiting for VFS writeback cache flush to MeshFS ({}/30)...",
                                            i
                                        );
                                        thread::sleep(Duration::from_secs(1));
                                    }
                                }
                                Err(parse_err) => {
                                    last_body =
                                        format!("malformed_stats={}: {}", parse_err, body);
                                    if i == 30 {
                                        drain_timed_out = true;
                                    } else {
                                        eprintln!(
                                            "    [!] Incomplete /vfs/stats payload ({}/30): {}",
                                            i, parse_err
                                        );
                                        thread::sleep(Duration::from_secs(1));
                                    }
                                }
                            }
                        }
                        Ok((status_code, body)) => {
                            last_body = format!("http_status={}: {}", status_code, body);
                            if i == 30 {
                                drain_timed_out = true;
                            } else {
                                eprintln!(
                                    "    [!] Unexpected HTTP {} from /vfs/stats ({}/30); retrying...",
                                    status_code, i
                                );
                                thread::sleep(Duration::from_secs(1));
                            }
                        }
                        Err(err) => {
                            // If RC port is not listening on attempt 1 AND mountpoint is already unmounted,
                            // the supervisor is already stopped. Otherwise retry and fail closed if unverified.
                            if i == 1
                                && err.starts_with("connection to ")
                                && matches!(is_path_mounted(&mountpoint), Ok(false))
                            {
                                break;
                            }
                            last_body = format!("rc_transport_error: {}", err);
                            if i == 30 {
                                drain_timed_out = true;
                            } else {
                                eprintln!(
                                    "    [!] /vfs/stats transport error ({}/30): {}",
                                    i, err
                                );
                                thread::sleep(Duration::from_secs(1));
                            }
                        }
                    }
                }

                if drain_timed_out {
                    let receipt = write_stranded_cache_receipt(
                        &mountpoint,
                        "VFS writeback drain not verified after 30s (pending/errored uploads or incomplete RC stats); local VFS cache preserved without destructive wipe.",
                        &last_body,
                    );
                    eprintln!(
                        "[!] ERROR: VFS drain not verified! Wrote stranded cache receipt to {} and preserved local VFS cache.",
                        receipt.display()
                    );
                    if !force_unmount {
                        clear_stop_sentinel(&mountpoint);
                        eprintln!(
                            "[-] Aborting unmount fail-closed so active rclone VFS writeback is not terminated prematurely (pass --force to override)."
                        );
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!(
                    "[*] No RC token file present; skipping VFS RC drain probe and detaching {}...",
                    mountpoint
                );
            }

            // Detach mountpoint first while NFSv3/v4 or FUSE-T loopback server is responsive.
            // If an active NFS loopback mount refuses to detach (`EBUSY`), abort before `/core/quit`
            // so the Darwin kernel NFS client never loses its live loopback socket.
            let first_detach = detach_macos_mountpoint(&mountpoint);
            if let Err(ref err) = first_detach {
                if is_nfs_mount_active(&mountpoint) {
                    clear_stop_sentinel(&mountpoint);
                    eprintln!("[-] Failed to unmount {}: {}", mountpoint, err);
                    return ExitCode::from(1);
                }
            }

            if let Some(ref rc_pass) = rc_pass_opt {
                let quit_ok = matches!(
                    http_request(
                        "POST",
                        &quit_url,
                        Some((RC_USER, rc_pass)),
                        Duration::from_secs(3),
                    ),
                    Ok((200, _))
                );
                if quit_ok {
                    for _ in 0..15 {
                        if http_request(
                            "POST",
                            &stats_url,
                            Some((RC_USER, rc_pass)),
                            Duration::from_millis(250),
                        )
                        .is_err()
                        {
                            break;
                        }
                        thread::sleep(Duration::from_millis(150));
                    }
                }
            }

            if let Err(err) = detach_macos_mountpoint(&mountpoint) {
                clear_stop_sentinel(&mountpoint);
                eprintln!("[-] Failed to unmount {}: {}", mountpoint, err);
                return ExitCode::from(1);
            }

            match is_path_mounted(&mountpoint) {
                Ok(false) => {
                    println!("[+] Volume {} unmounted cleanly.", mountpoint);
                    ExitCode::SUCCESS
                }
                Ok(true) => {
                    clear_stop_sentinel(&mountpoint);
                    eprintln!(
                        "[-] Unmount verification failed: {} remains mounted in system mount table (volume busy).",
                        mountpoint
                    );
                    ExitCode::from(1)
                }
                Err(err) => {
                    eprintln!(
                        "[-] Unable to verify mount table state after unmounting {}: {}",
                        mountpoint, err
                    );
                    ExitCode::from(1)
                }
            }
        }
        "install-userland" | "install-launchd" => {
            print_banner();
            let (mountpoint, endpoint, bucket, _cache_max) =
                parse_positional_or_flag_args(&args, false);
            let home = env::var("HOME").unwrap_or_else(|_| "/Users/Shared".to_string());
            let plist_dir = Path::new(&home).join("Library/LaunchAgents");
            let log_dir = Path::new(&home).join("Library/Logs");
            if let Err(e) = fs::create_dir_all(&plist_dir) {
                eprintln!("[-] Failed to create LaunchAgents directory: {}", e);
                return ExitCode::from(1);
            }
            let _ = fs::create_dir_all(&log_dir);
            let _ = fs::create_dir_all(&mountpoint);

            let plist_path = plist_dir.join(format!("{}.plist", LAUNCHD_LABEL));
            let self_bin = find_self_bin();
            let plist_xml = generate_launchd_plist(
                &self_bin,
                &mountpoint,
                &endpoint,
                &bucket,
                &log_dir.to_string_lossy(),
                false,
            );

            if let Err(e) = fs::write(&plist_path, plist_xml) {
                eprintln!("[-] Failed to write LaunchAgent plist: {}", e);
                return ExitCode::from(1);
            }

            println!(
                "[*] Registering Pure Userland LaunchAgent at {}...",
                plist_path.display()
            );
            let _ = Command::new("launchctl")
                .args(["unload", &plist_path.to_string_lossy()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();

            match Command::new("launchctl")
                .args(["load", "-w", &plist_path.to_string_lossy()])
                .status()
            {
                Ok(s) if s.success() => {
                    println!(
                        "[+] LaunchAgent {} installed and loaded in Pure Userland mode.",
                        LAUNCHD_LABEL
                    );
                    ExitCode::SUCCESS
                }
                _ => {
                    println!(
                        "[!] LaunchAgent plist written to {}. Load manually with: launchctl load -w {}",
                        plist_path.display(),
                        plist_path.display()
                    );
                    ExitCode::SUCCESS
                }
            }
        }
        "install-global" => {
            print_banner();
            let (mountpoint, endpoint, bucket, _cache_max) =
                parse_positional_or_flag_args(&args, true);
            let plist_dir = Path::new("/Library/LaunchDaemons");
            let log_dir = Path::new("/var/log");
            let plist_path = plist_dir.join(format!("{}.plist", LAUNCHD_LABEL));
            let self_bin = find_self_bin();
            let plist_xml = generate_launchd_plist(
                &self_bin,
                &mountpoint,
                &endpoint,
                &bucket,
                &log_dir.to_string_lossy(),
                true,
            );

            let _ = fs::create_dir_all(&mountpoint);
            if let Err(e) = fs::write(&plist_path, plist_xml) {
                eprintln!(
                    "[-] Failed to write {} (root / sudo privileges required for install-global): {}",
                    plist_path.display(),
                    e
                );
                return ExitCode::from(1);
            }

            println!(
                "[*] Registering Global System LaunchDaemon at {}...",
                plist_path.display()
            );
            println!(
                "    This mode exposes {} concurrently to Finder GUI and headless SSH / AI agents.",
                mountpoint
            );
            let _ = Command::new("launchctl")
                .args(["unload", &plist_path.to_string_lossy()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();

            match Command::new("launchctl")
                .args(["load", "-w", &plist_path.to_string_lossy()])
                .status()
            {
                Ok(s) if s.success() => {
                    println!(
                        "[+] LaunchDaemon {} installed and loaded in Global System Mode.",
                        LAUNCHD_LABEL
                    );
                    ExitCode::SUCCESS
                }
                _ => {
                    eprintln!(
                        "[-] Failed to load LaunchDaemon via launchctl (run with sudo)."
                    );
                    ExitCode::from(1)
                }
            }
        }
        "uninstall" | "uninstall-launchd" => {
            print_banner();
            let mut removed_any = false;
            if let Ok(home) = env::var("HOME") {
                let user_plist = Path::new(&home)
                    .join("Library/LaunchAgents")
                    .join(format!("{}.plist", LAUNCHD_LABEL));
                if user_plist.exists() {
                    let _ = Command::new("launchctl")
                        .args(["unload", "-w", &user_plist.to_string_lossy()])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                    if fs::remove_file(&user_plist).is_ok() {
                        println!(
                            "[+] Unloaded and removed user LaunchAgent: {}",
                            user_plist.display()
                        );
                        removed_any = true;
                    }
                }
            }

            let global_plist =
                Path::new("/Library/LaunchDaemons").join(format!("{}.plist", LAUNCHD_LABEL));
            if global_plist.exists() {
                let _ = Command::new("launchctl")
                    .args(["unload", "-w", &global_plist.to_string_lossy()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                match fs::remove_file(&global_plist) {
                    Ok(()) => {
                        println!(
                            "[+] Unloaded and removed system LaunchDaemon: {}",
                            global_plist.display()
                        );
                        removed_any = true;
                    }
                    Err(e) => {
                        eprintln!(
                            "[-] Could not remove {} (try running with sudo): {}",
                            global_plist.display(),
                            e
                        );
                    }
                }
            }

            if !removed_any {
                println!("[*] No active LaunchAgent or LaunchDaemon plist found to remove.");
            }
            ExitCode::SUCCESS
        }
        "status" => {
            print_banner();
            let endpoint = args
                .get(2)
                .filter(|a| !a.starts_with('-'))
                .cloned()
                .unwrap_or_else(default_endpoint);
            let health_url = format!("{}/healthz", endpoint.trim_end_matches('/'));
            let rc_stats_url = format!("http://{}/vfs/stats", RC_ADDR);

            println!("Mount Backend       : {}", detect_fuse_backend().description());
            println!("rclone Binary       : {}", find_rclone_bin());
            println!("[*] Probing MeshFS Gateway health at {}...", health_url);
            let gw_ok = match http_request("GET", &health_url, None, Duration::from_secs(3)) {
                Ok((code, body)) if (200..300).contains(&code) => {
                    println!("[+] Gateway healthy: {}", body);
                    true
                }
                Ok((code, body)) => {
                    eprintln!(
                        "[-] Gateway health probe returned HTTP {} at {}: {}",
                        code, health_url, body
                    );
                    false
                }
                Err(err) => {
                    eprintln!("[-] Gateway health probe failed at {}: {}", health_url, err);
                    false
                }
            };

            println!(
                "[*] Probing local VFS Remote Control stats at {}...",
                rc_stats_url
            );
            let mut rc_sec_err = false;
            match load_existing_rc_pass() {
                Ok(Some(rc_pass)) => {
                    match http_request(
                        "POST",
                        &rc_stats_url,
                        Some((RC_USER, &rc_pass)),
                        Duration::from_secs(2),
                    ) {
                        Ok((200, body)) => {
                            println!("{}", body);
                        }
                        Ok((code, body)) => {
                            eprintln!(
                                "[!] Local VFS RC ({}) returned HTTP {}: {}",
                                rc_stats_url, code, body
                            );
                        }
                        Err(_) => {
                            println!(
                                "[!] Local VFS RC ({}) not reachable (no active local mount).",
                                rc_stats_url
                            );
                        }
                    }
                }
                Ok(None) => {
                    println!(
                        "[!] Local VFS RC inactive (no RC token file at {}; no active local mount).",
                        rc_token_file_path().display()
                    );
                }
                Err(err) => {
                    eprintln!("[-] {}", err);
                    rc_sec_err = true;
                }
            }

            if !gw_ok {
                ExitCode::from(4)
            } else if rc_sec_err {
                ExitCode::from(3)
            } else {
                ExitCode::SUCCESS
            }
        }
        other => {
            eprintln!("[-] Unknown command: {}", other);
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rclone_args_never_expose_secrets_in_argv() {
        let args = build_rclone_args(
            "/Volumes/MeshFS",
            "http://127.0.0.1:9000",
            "meshfs-default",
            false,
        );
        assert!(args.iter().all(|a| !a.contains("secret-access-key")));
        assert!(args.iter().all(|a| !a.contains("access-key-id")));
        assert!(args.iter().all(|a| !a.contains("--rc-pass")));
    }

    #[test]
    fn test_global_mode_adds_allow_other_and_volname() {
        let args = build_rclone_args(
            "/Volumes/MeshFS",
            "http://127.0.0.1:9000",
            "meshfs-default",
            true,
        );
        assert!(args.contains(&"--volname=MeshFS-CAS".to_string()));
        assert!(args.contains(&"-o".to_string()));
        assert!(args.contains(&"allow_other".to_string()));
    }

    #[test]
    fn test_default_endpoint_is_infrastructure_agnostic() {
        let ep = default_endpoint();
        assert_eq!(ep, "http://127.0.0.1:9000");
        assert!(!ep.contains("198.51.100."));
    }

    #[test]
    fn test_plist_xml_generation_and_escaping() {
        let plist = generate_launchd_plist(
            "/Library/Application Support/PodMesh/bin/podmesh-macos-mount",
            "/Users/operator/MeshFS & Vol <1>",
            "http://127.0.0.1:9000",
            "meshfs-default",
            "/Users/operator/Library/Logs",
            true,
        );
        assert!(plist.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(plist.contains("<string>pro.xavdp.podmesh-mount</string>"));
        assert!(plist.contains("<string>/Users/operator/MeshFS &amp; Vol &lt;1&gt;</string>"));
        assert!(plist.contains("<string>--global</string>"));
        assert!(plist.contains("</plist>"));
    }

    #[test]
    fn test_plist_never_embeds_plaintext_secrets() {
        let plist = generate_launchd_plist(
            "/usr/local/bin/podmesh-macos-mount",
            "/Volumes/MeshFS",
            "http://127.0.0.1:9000",
            "meshfs-default",
            "/var/log",
            true,
        );
        assert!(!plist.contains("AWS_SECRET_ACCESS_KEY"));
        assert!(!plist.contains("MESHFS_SECRET_KEY"));
        assert!(!plist.contains("RCLONE_S3_SECRET_ACCESS_KEY"));
    }

    #[test]
    fn test_vfs_cache_max_size_and_unicode_normalization() {
        let args = build_rclone_args_with_cache(
            "/Volumes/MeshFS",
            "http://127.0.0.1:9000",
            "meshfs-default",
            false,
            "25G",
        );
        assert!(args.contains(&"--vfs-cache-max-size=25G".to_string()));
        assert!(args.contains(&"--local-unicode-normalization".to_string()));
    }

    #[test]
    fn test_rc_port_requires_authentication() {
        let args = build_rclone_args(
            "/Volumes/MeshFS",
            "http://127.0.0.1:9000",
            "meshfs-default",
            false,
        );
        assert!(args.contains(&"--rc-user=podmesh".to_string()));
        assert!(!args.contains(&"--rc-no-auth".to_string()));
    }

    #[test]
    fn test_stranded_cache_receipt_formatting() {
        let receipt = format_stranded_cache_receipt(
            "/Volumes/MeshFS",
            "timeout on 507 QuotaExceeded",
            "{\"uploadsQueued\": 3}",
            1730000000,
        );
        assert!(receipt.contains("\"schema\": \"podmesh.macos.stranded-cache.v1\""));
        assert!(receipt.contains("\"destructive_cache_wipe_refused\": true"));
        assert!(receipt.contains("\"mountpoint\": \"/Volumes/MeshFS\""));
    }

    #[test]
    fn test_stop_sentinel_slug() {
        let path = stop_sentinel_path("/Volumes/MeshFS");
        assert_eq!(
            path,
            PathBuf::from("/tmp/podmesh-unmount-volumes-meshfs.stop")
        );
    }

    #[test]
    fn test_missing_credentials_fail_closed() {
        let non_existent = vec![PathBuf::from("/tmp/podmesh-nonexistent-creds-99999.env")];
        let res = load_credentials_from_sources(None, None, &non_existent, false);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("FAIL-CLOSED"));
    }

    #[test]
    #[cfg(unix)]
    fn test_env_file_permissions_reject_0644_and_accept_0600() {
        let path_bad = PathBuf::from(format!(
            "/tmp/podmesh-macos-test-0644-{}.env",
            std::process::id()
        ));
        let path_ok = PathBuf::from(format!(
            "/tmp/podmesh-macos-test-0600-{}.env",
            std::process::id()
        ));
        let content = "MESHFS_ACCESS_KEY=ak1\nMESHFS_SECRET_KEY=sk1\n";

        fs::write(&path_bad, content).unwrap();
        fs::set_permissions(&path_bad, fs::Permissions::from_mode(0o644)).unwrap();
        let err_res = load_credentials_from_sources(None, None, &[path_bad.clone()], false);
        let _ = fs::remove_file(&path_bad);
        assert!(err_res.is_err());
        assert!(err_res.unwrap_err().contains("SECURITY VIOLATION"));

        fs::write(&path_ok, content).unwrap();
        fs::set_permissions(&path_ok, fs::Permissions::from_mode(0o600)).unwrap();
        let ok_res = load_credentials_from_sources(None, None, &[path_ok.clone()], false);
        let _ = fs::remove_file(&path_ok);
        assert_eq!(ok_res.unwrap(), ("ak1".to_string(), "sk1".to_string()));
    }

    #[test]
    fn test_random_rc_token_shares_zero_substring_with_s3_secret() {
        let fake_s3_secret = "UltraSecretS3KeyMaterial9876543210";
        let token1 = generate_random_rc_token();
        let token2 = generate_random_rc_token();
        assert_eq!(token1.len(), 32);
        assert_ne!(token1, token2);
        assert!(!token1.contains(&fake_s3_secret[..8]));
        assert!(!fake_s3_secret.contains(&token1[..8]));
    }

    #[test]
    fn test_native_nfs_loopback_backend_uses_nfsmount_and_valid_apple_flags() {
        let backend = FuseBackend::NativeNfsLoopback("/sbin/mount_nfs".to_string());
        let args = build_rclone_args_for_backend(
            "/Users/operator/MeshFS",
            "http://127.0.0.1:9000",
            "meshfs-default",
            false,
            "10G",
            &backend,
            false,
        );
        assert_eq!(args[0], "nfsmount");
        assert!(args.contains(&"--noappledouble".to_string()));
        assert!(args.contains(&"--noapplexattr".to_string()));
        assert!(args.contains(&"--no-unicode-normalization=false".to_string()));
        assert!(args.iter().all(|a| !a.contains("--apple-double")));
        assert!(args.iter().all(|a| !a.contains("--no-applexattr")));
    }

    #[test]
    fn test_fuset_cmount_selection_and_homebrew_nfsmount_fallback() {
        let fuset = FuseBackend::FuseT("/Library/Application Support/fuse-t".to_string());
        let args_cmount = build_rclone_args_for_backend(
            "/Users/operator/MeshFS",
            "http://127.0.0.1:9000",
            "meshfs-default",
            false,
            "10G",
            &fuset,
            true,
        );
        assert_eq!(args_cmount[0], "mount");

        let args_brew = build_rclone_args_for_backend(
            "/Users/operator/MeshFS",
            "http://127.0.0.1:9000",
            "meshfs-default",
            false,
            "10G",
            &fuset,
            false,
        );
        assert_eq!(args_brew[0], "nfsmount");
    }

    #[test]
    fn test_detect_fuse_backend_priority_order() {
        let existing = "/tmp";
        let missing = "/tmp/podmesh-nonexistent-backend-999999";

        assert_eq!(
            detect_fuse_backend_from_paths(&[existing], existing, existing),
            FuseBackend::FuseT(existing.to_string())
        );
        assert_eq!(
            detect_fuse_backend_from_paths(&[missing], existing, existing),
            FuseBackend::MacFuse(existing.to_string())
        );
        assert_eq!(
            detect_fuse_backend_from_paths(&[missing], missing, existing),
            FuseBackend::NativeNfsLoopback(existing.to_string())
        );
        assert_eq!(
            detect_fuse_backend_from_paths(&[missing], missing, missing),
            FuseBackend::Unknown
        );
    }

    #[test]
    fn test_base64_encode_rfc4648() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(
            base64_encode(b"podmesh:0123456789abcdef0123456789abcdef"),
            "cG9kbWVzaDowMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZg=="
        );
    }

    #[test]
    fn test_http_request_ephemeral_tcp_200_401_and_post() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback");
        let addr = listener.local_addr().expect("local_addr");
        let expected_auth = format!(
            "Authorization: Basic {}",
            base64_encode(b"podmesh:rc-token-ephemeral-987654")
        );

        let server = thread::spawn(move || {
            for req_idx in 0..3 {
                let (mut stream, _) = listener.accept().expect("accept client");
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let mut raw = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            raw.extend_from_slice(&buf[..n]);
                            if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let req_text = String::from_utf8_lossy(&raw);
                let resp = match req_idx {
                    0 => {
                        assert!(req_text.starts_with("GET /healthz HTTP/1.1\r\n"));
                        assert!(req_text.contains("Connection: close\r\n"));
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}"
                    }
                    1 => {
                        assert!(req_text.starts_with("POST /vfs/stats HTTP/1.1\r\n"));
                        assert!(!req_text.contains(&expected_auth));
                        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"rclone\"\r\nConnection: close\r\n\r\nUnauthorized"
                    }
                    _ => {
                        assert!(req_text.starts_with("POST /vfs/stats HTTP/1.1\r\n"));
                        assert!(req_text.contains(&expected_auth));
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n29\r\n{\"uploadsInProgress\":0,\"uploadsQueued\":0}\r\n0\r\n\r\n"
                    }
                };
                stream.write_all(resp.as_bytes()).expect("write response");
                let _ = stream.flush();
            }
        });

        let base_url = format!("http://{}", addr);

        // 1. Unauthenticated GET /healthz -> 200
        let (c1, b1) = http_request(
            "GET",
            &format!("{}/healthz", base_url),
            None,
            Duration::from_secs(2),
        )
        .expect("GET /healthz");
        assert_eq!(c1, 200);
        assert_eq!(b1, "{\"status\":\"ok\"}");

        // 2. Unauthenticated/wrong-password POST /vfs/stats -> 401
        let (c2, b2) = http_request(
            "POST",
            &format!("{}/vfs/stats", base_url),
            Some(("podmesh", "wrong-token")),
            Duration::from_secs(2),
        )
        .expect("POST /vfs/stats 401");
        assert_eq!(c2, 401);
        assert_eq!(b2, "Unauthorized");

        // 3. Authenticated POST /vfs/stats (chunked response) -> 200
        let (c3, b3) = http_request(
            "POST",
            &format!("{}/vfs/stats", base_url),
            Some(("podmesh", "rc-token-ephemeral-987654")),
            Duration::from_secs(2),
        )
        .expect("POST /vfs/stats 200");
        assert_eq!(c3, 200);
        assert_eq!(b3, "{\"uploadsInProgress\":0,\"uploadsQueued\":0}");

        server.join().expect("server thread join");
    }

    #[test]
    fn test_rclone_supports_cmount_exact_token_parsing() {
        let brew_darwin = "\
rclone v1.75.2
- os/version: darwin 26.6 (64 bit)
- os/type: darwin
- go/tags: none
";
        assert!(!parse_rclone_version_supports_cmount(brew_darwin));

        let substring_trap_nocmount = "\
rclone v1.75.2-cmount-custom
- os/type: darwin
- go/tags: nocmount,cmount2
";
        assert!(!parse_rclone_version_supports_cmount(
            substring_trap_nocmount
        ));

        let darwin_exact_single = "- os/type: darwin\n- go/tags: cmount\n";
        assert!(parse_rclone_version_supports_cmount(darwin_exact_single));

        let darwin_comma_list = "- os/type: darwin\n- go/tags: noselfupdate,cmount,fuse\n";
        assert!(parse_rclone_version_supports_cmount(darwin_comma_list));

        let darwin_space_list = "- os/type: darwin\n- go/tags: noselfupdate cmount\n";
        assert!(parse_rclone_version_supports_cmount(darwin_space_list));

        let darwin_colon_list = "os/type: darwin\ngo/tags: a:cmount:b\n";
        assert!(parse_rclone_version_supports_cmount(darwin_colon_list));

        let linux_default = "- os/type: linux\n- go/tags: none\n";
        assert!(parse_rclone_version_supports_cmount(linux_default));

        assert!(!parse_rclone_version_supports_cmount(""));
    }

    #[test]
    #[cfg(unix)]
    fn test_rc_token_atomic_0600_uid_check_and_readonly_status() {
        let euid = current_effective_uid().expect("effective uid");
        let missing_path = PathBuf::from(format!(
            "/tmp/podmesh-macos-missing-rc-{}.token",
            std::process::id()
        ));
        let _ = fs::remove_file(&missing_path);

        // Read-only status path: missing token returns Ok(None) without creating file on disk
        let missing_res = read_existing_rc_token_file_for_uid(&missing_path, euid).unwrap();
        assert_eq!(missing_res, None);
        assert!(!missing_path.exists());

        // Pre-existing 0644 file at token_path is atomically replaced with a 0600 inode
        let token_path = PathBuf::from(format!(
            "/tmp/podmesh-macos-atomic-rc-{}.token",
            std::process::id()
        ));
        fs::write(&token_path, "insecure-old-0644-token-value-0000").unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o644)).unwrap();

        let bad_perm_err =
            read_existing_rc_token_file_for_uid(&token_path, euid).expect_err("reject 0644");
        assert!(bad_perm_err.contains("SECURITY VIOLATION"));

        let fresh_token = generate_random_rc_token();
        write_rc_token_atomically(&token_path, &fresh_token).expect("atomic 0600 write");

        let meta = fs::symlink_metadata(&token_path).expect("stat atomic token");
        assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
        assert_eq!(meta.uid(), euid);

        // Matching UID + 0600 succeeds
        let read_ok = read_existing_rc_token_file_for_uid(&token_path, euid)
            .expect("valid token read")
            .expect("some token");
        assert_eq!(read_ok, fresh_token);

        // Mismatched UID fails closed
        let wrong_uid = euid.wrapping_add(1);
        let uid_err =
            read_existing_rc_token_file_for_uid(&token_path, wrong_uid).expect_err("reject uid");
        assert!(uid_err.contains("SECURITY VIOLATION"));
        assert!(uid_err.contains("UID"));

        // 0700 (owner exec bit > 0600) fails closed
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o700)).unwrap();
        let exec_err =
            read_existing_rc_token_file_for_uid(&token_path, euid).expect_err("reject 0700");
        assert!(exec_err.contains("SECURITY VIOLATION"));

        let _ = fs::remove_file(&token_path);
    }

    #[test]
    fn test_podmesh_keychain_path_argument_builder() {
        let default_args = build_macos_keychain_args("ak-prod", None);
        assert_eq!(
            default_args,
            vec![
                "find-generic-password",
                "-s",
                "podmesh-macos-mount",
                "-a",
                "ak-prod",
                "-w",
            ]
        );

        let blank_args = build_macos_keychain_args("ak-prod", Some("   "));
        assert_eq!(blank_args.len(), 6);

        let custom_args =
            build_macos_keychain_args("ak-prod", Some(" /tmp/podmesh-qual.keychain-db "));
        assert_eq!(
            custom_args.last().map(String::as_str),
            Some("/tmp/podmesh-qual.keychain-db")
        );
    }

    #[test]
    fn test_mount_table_parsing_and_busy_unmount_rejection() {
        let sample_mount_table = "\
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
devfs on /dev (devfs, local, nobrowse)
localhost:/ on /Users/operator/MeshFS-LiveTest-Other (nfs, nodev, nosuid, mounted by operator)
localhost:/ on /private/tmp/podmesh-live-mnt (nfs, nodev, nosuid, mounted by operator)
";
        // Sibling prefix `/Users/operator/MeshFS-LiveTest-Other` must NOT false-match `/Users/operator/MeshFS-LiveTest`
        assert!(verify_mountpoint_detached_in_table(
            "/Users/operator/MeshFS-LiveTest",
            sample_mount_table
        )
        .is_ok());

        // Busy mount at `/private/tmp/podmesh-live-mnt` MUST fail verification even when queried via `/tmp/podmesh-live-mnt/`
        let busy_err = verify_mountpoint_detached_in_table(
            "/tmp/podmesh-live-mnt/",
            sample_mount_table,
        )
        .expect_err("busy mountpoint must return Err");
        assert!(busy_err.contains("still mounted"));
    }

    #[test]
    fn test_http_truncation_and_vfs_drain_positive_zero_proof() {
        // 1. Empty or truncated /vfs/stats bodies MUST fail closed (`Err`), never falsely certify clean drain!
        assert!(vfs_stats_confirm_clean_drain("").is_err());
        assert!(vfs_stats_confirm_clean_drain("{}").is_err());
        assert!(vfs_stats_confirm_clean_drain("{\"uploadsInProgress\":0}").is_err());
        assert!(
            vfs_stats_confirm_clean_drain("{\"diskCache\":{\"uploadsInProgress\":0}}").is_err()
        );
        // Missing outer closing brace (balanced inner brace only) MUST fail structural JSON parsing!
        assert!(vfs_stats_confirm_clean_drain(
            r#"{"diskCache":{"erroredFiles":0,"uploadsInProgress":0,"uploadsQueued":0}"#
        )
        .is_err());
        // Counters placed outside diskCache MUST fail!
        assert!(vfs_stats_confirm_clean_drain(
            r#"{"diskCache":{},"erroredFiles":0,"uploadsInProgress":0,"uploadsQueued":0}"#
        )
        .is_err());

        // 2. Non-zero pending or errored counters return `Ok(false)` (dirty)
        let dirty_queued = r#"{"diskCache":{"erroredFiles":0,"uploadsInProgress":0,"uploadsQueued":1}}"#;
        assert_eq!(vfs_stats_confirm_clean_drain(dirty_queued), Ok(false));

        let dirty_errored = r#"{"diskCache":{"erroredFiles":2,"uploadsInProgress":0,"uploadsQueued":0}}"#;
        assert_eq!(vfs_stats_confirm_clean_drain(dirty_errored), Ok(false));

        // 3. Complete `diskCache` with explicit zero counters returns `Ok(true)`
        let clean_stats =
            r#"{"diskCache":{"bytesUsed":0,"erroredFiles":0,"outOfSpace":false,"uploadsInProgress":0,"uploadsQueued":0}}"#;
        assert_eq!(vfs_stats_confirm_clean_drain(clean_stats), Ok(true));

        // 4. Multi-byte UTF-8 truly split across TWO chunk boundaries decodes without panic; missing 0-chunk or incomplete trailer fails closed
        let utf8_split_chunked = b"1\r\n\xc3\r\n1\r\n\xa9\r\n0\r\n\r\n";
        let decoded = decode_chunked_body_bytes(utf8_split_chunked).expect("utf8 split chunked");
        assert_eq!(std::str::from_utf8(&decoded).unwrap(), "é");
        let with_trailer_ok = b"2\r\nok\r\n0\r\nX-Test: value\r\n\r\n";
        assert_eq!(decode_chunked_body_bytes(with_trailer_ok).unwrap(), b"ok");
        assert!(decode_chunked_body_bytes(b"5\r\nhello\r\n").is_err());
        assert!(decode_chunked_body_bytes(b"2\r\nok\r\n0\r\nX-Test: value\r\n").is_err());

        // 5. Truncated Content-Length and missing header terminator over TCP fail closed (`Err`)
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for idx in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let mut req = [0u8; 512];
                let _ = s.read(&mut req);
                let wire: &[u8] = if idx == 0 {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"partial\":"
                } else {
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked"
                };
                let _ = s.write_all(wire);
                let _ = s.flush();
            }
        });

        let url = format!("http://{}/vfs/stats", addr);
        let err1 = http_request("POST", &url, None, Duration::from_secs(2))
            .expect_err("truncated Content-Length must fail");
        assert!(err1.contains("truncated HTTP response body"));

        let err2 = http_request("POST", &url, None, Duration::from_secs(2))
            .expect_err("missing header terminator must fail");
        assert!(err2.contains("incomplete HTTP response"));

        server.join().unwrap();
    }
}
