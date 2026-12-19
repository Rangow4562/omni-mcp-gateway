#![forbid(unsafe_code)]
//! Pure-Rust Read-Only Localhost WebDAV VFS Mount Adapter (P2-11, v7.1.0).
//!
//! Exposes an `omni_vfs::Vfs` over RFC 4918 WebDAV strictly bound to `127.0.0.1:<port>` so
//! macOS (`mount_webdav`) and Windows (`net use` / WebClient) can mount OmniMCP virtual
//! filesystems without third-party kernel drivers or C dependencies.
//!
//! Supported methods:
//! - `OPTIONS` (`DAV: 1`, `Allow: OPTIONS, PROPFIND, GET, HEAD, POST`)
//! - `PROPFIND` (`Depth: 0` and `Depth: 1`, strictly XML-escaped `<D:multistatus>`)
//! - `GET` / `HEAD` (`Range: bytes=start-end` -> `206 Partial Content`, `416` on invalid range,
//!   `Content-Length`, `Content-Type`, `ETag` incorporating `vfs.generation()`)
//! - `POST /.omni/exec/<tool_path>` (optional ephemeral-token-authenticated tool invocation via
//!   constant-time `Authorization: Bearer <ephemeral_token>`)
//! - All write methods (`PUT`, `DELETE`, `MKCOL`, `COPY`, `MOVE`, `PROPPATCH`, `LOCK`, `UNLOCK`)
//!   strictly return `405 Method Not Allowed`.

use crate::extension::vfs_bridge::global_vfs_metrics;
use crate::models::{constant_time_eq, gather_entropy};
use omni_vfs::json::JsonValue as VfsJsonValue;
use omni_vfs::{Attr, FileKind, FsError, ToolStatus, Vfs};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// Maximum total HTTP request header size accepted by the localhost WebDAV server (32 KiB).
pub const WEBDAV_MAX_HEADER_BYTES: usize = 32 * 1024;
/// Maximum HTTP request body size accepted (`POST /.omni/exec/...` and `PROPFIND` XML).
pub const WEBDAV_MAX_BODY_BYTES: usize = omni_vfs::MAX_TOOL_INPUT;
/// Per-request idle read timeout on keep-alive connections.
const WEBDAV_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Allow header advertised by `OPTIONS` and `405 Method Not Allowed`.
pub const WEBDAV_ALLOW_HEADER: &str = "OPTIONS, PROPFIND, GET, HEAD, POST";

/// Generates a 256-bit cryptographically random lowercase hex ephemeral token.
pub fn generate_ephemeral_token() -> String {
    let mut buf = [0u8; 32];
    gather_entropy(&mut buf);
    let mut out = String::with_capacity(64);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Configuration for the localhost-only read-only WebDAV VFS adapter.
#[derive(Clone, Debug)]
pub struct WebDavConfig {
    /// TCP port to bind on `127.0.0.1` (`0` selects an ephemeral OS-assigned port).
    pub port: u16,
    /// Optional ephemeral Bearer token enabling `POST /.omni/exec/<tool_path>`.
    /// When `None`, `POST /.omni/exec/...` is rejected with `403 Forbidden`.
    pub exec_token: Option<String>,
    /// Maximum HTTP request header size in bytes.
    pub max_header_bytes: usize,
    /// Maximum HTTP request body size in bytes.
    pub max_body_bytes: usize,
}

impl Default for WebDavConfig {
    fn default() -> Self {
        Self {
            port: 0,
            exec_token: Some(generate_ephemeral_token()),
            max_header_bytes: WEBDAV_MAX_HEADER_BYTES,
            max_body_bytes: WEBDAV_MAX_BODY_BYTES,
        }
    }
}

impl WebDavConfig {
    pub fn new(port: u16) -> Self {
        Self {
            port,
            ..Self::default()
        }
    }

    pub fn with_exec_token(mut self, token: Option<String>) -> Self {
        self.exec_token = token;
        self
    }
}

/// Handle to a running localhost WebDAV server task.
pub struct WebDavServerHandle {
    local_addr: SocketAddr,
    exec_token: Option<String>,
    shutdown_tx: Option<watch::Sender<bool>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl WebDavServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.local_addr.port())
    }

    pub fn exec_token(&self) -> Option<&str> {
        self.exec_token.as_deref()
    }

    /// Signals the accept loop to stop and awaits its termination.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for WebDavServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }
}

/// Binds strictly to `127.0.0.1:<port>` and spawns the read-only WebDAV server loop.
pub async fn spawn_webdav_server(
    vfs: Arc<Vfs>,
    config: WebDavConfig,
) -> Result<WebDavServerHandle, String> {
    let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, config.port));
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("Failed to bind localhost WebDAV listener on {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("Failed to query WebDAV listener local_addr: {e}"))?;
    if !local_addr.ip().is_loopback() {
        return Err(format!(
            "Refusing to serve WebDAV on non-loopback address {local_addr}"
        ));
    }

    let exec_token = config.exec_token.clone();
    let cfg = Arc::new(config);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let join_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            if !peer.ip().is_loopback() {
                                drop(stream);
                                continue;
                            }
                            let _ = stream.set_nodelay(true);
                            let vfs_c = vfs.clone();
                            let cfg_c = cfg.clone();
                            tokio::spawn(async move {
                                handle_connection(stream, vfs_c, cfg_c).await;
                            });
                        }
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(WebDavServerHandle {
        local_addr,
        exec_token,
        shutdown_tx: Some(shutdown_tx),
        join_handle: Some(join_handle),
    })
}

/// Escapes XML special characters (`&`, `<`, `>`, `"`, `'`) per RFC 4918 / XML 1.0.
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Percent-encodes a single URI path segment using RFC 3986 unreserved characters.
fn percent_encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for &b in segment.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn build_href(segments: &[String], is_dir: bool) -> String {
    if segments.is_empty() {
        return "/".to_string();
    }
    let mut href = String::new();
    for seg in segments {
        href.push('/');
        href.push_str(&percent_encode_segment(seg));
    }
    if is_dir {
        href.push('/');
    }
    href
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes a request target path, rejecting malformed percent-encoding, NUL/control bytes,
/// backslashes, and any `..` path traversal segments.
pub fn decode_and_validate_path(raw_target: &str) -> Result<Vec<String>, (u16, &'static str)> {
    // Support both origin-form (`/tools/ping`) and absolute-URI (`http://127.0.0.1:8080/tools/ping`).
    let path_and_query = if let Some(after_scheme) =
        raw_target.strip_prefix("http://").or_else(|| {
            raw_target
                .strip_prefix("https://")
                .or_else(|| raw_target.strip_prefix("HTTP://"))
                .or_else(|| raw_target.strip_prefix("HTTPS://"))
        }) {
        match after_scheme.find('/') {
            Some(idx) => &after_scheme[idx..],
            None => "/",
        }
    } else {
        raw_target
    };

    let raw_path = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or(path_and_query);

    if raw_path.is_empty() || !raw_path.starts_with('/') {
        return Err((400, "Bad Request"));
    }

    // Reject raw backslashes or NULs early.
    if raw_path.contains('\\') || raw_path.contains('\0') {
        return Err((403, "Forbidden"));
    }

    // Split on literal `/` BEFORE percent-decoding so `%2F` cannot smuggle extra segments or `..`.
    let mut segments = Vec::new();
    for raw_seg in raw_path.split('/') {
        if raw_seg.is_empty() {
            continue;
        }
        let decoded = percent_decode_segment(raw_seg)?;
        if decoded.contains('/') || decoded.contains('\\') {
            return Err((403, "Forbidden"));
        }
        if decoded == ".." {
            return Err((403, "Forbidden"));
        }
        if decoded == "." {
            continue;
        }
        segments.push(decoded);
    }
    Ok(segments)
}

fn percent_decode_segment(raw: &str) -> Result<String, (u16, &'static str)> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err((400, "Bad Request"));
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or((400, "Bad Request"))?;
            let lo = hex_nibble(bytes[i + 2]).ok_or((400, "Bad Request"))?;
            let decoded_byte = (hi << 4) | lo;
            if decoded_byte == 0 || decoded_byte < 0x20 || decoded_byte == 0x7F {
                return Err((400, "Bad Request"));
            }
            out.push(decoded_byte);
            i += 3;
        } else {
            let b = bytes[i];
            if b == 0 || b < 0x20 || b == 0x7F {
                return Err((400, "Bad Request"));
            }
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| (400, "Bad Request"))
}

/// Parses an HTTP `Range: bytes=...` header against `total_len`.
/// Returns `Some((start, end_inclusive))` or `None` for `416 Range Not Satisfiable`.
pub fn parse_byte_range(header: &str, total_len: u64) -> Option<(u64, u64)> {
    if total_len == 0 {
        return None;
    }
    let trimmed = header.trim();
    if trimmed.len() < 6 || !trimmed[..6].eq_ignore_ascii_case("bytes=") {
        return None;
    }
    let spec = trimmed[6..].trim();
    if spec.is_empty() || spec.contains(',') {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();

    if start_s.is_empty() {
        // Suffix range: bytes=-N
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix);
        Some((start, total_len - 1))
    } else if end_s.is_empty() {
        // Open-ended range: bytes=start-
        let start: u64 = start_s.parse().ok()?;
        if start >= total_len {
            return None;
        }
        Some((start, total_len - 1))
    } else {
        // Closed range: bytes=start-end
        let start: u64 = start_s.parse().ok()?;
        let end: u64 = end_s.parse().ok()?;
        if start > end || start >= total_len {
            return None;
        }
        Some((start, end.min(total_len - 1)))
    }
}

/// Pure-Rust Howard Hinnant civil-from-days calendar conversion from Unix epoch seconds.
fn unix_secs_to_utc_parts(secs: u64) -> (i64, u32, u32, u32, u32, u32, usize) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = (rem / 3_600) as u32;
    let min = ((rem % 3_600) / 60) as u32;
    let sec = (rem % 60) as u32;
    // 1970-01-01 was Thursday (4 with Sunday=0).
    let wday = ((days + 4).rem_euclid(7)) as usize;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m, d, hour, min, sec, wday)
}

fn format_http_date(t: SystemTime) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let (year, month, day, hour, min, sec, wday) = unix_secs_to_utc_parts(secs);
    let month_name = MONTHS[(month.saturating_sub(1) as usize).min(11)];
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DAYS[wday], day, month_name, year, hour, min, sec
    )
}

fn format_iso8601_utc(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let (year, month, day, hour, min, sec, _) = unix_secs_to_utc_parts(secs);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn sanitize_header_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == 0 || b < 0x20)
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn content_type_for_node(vfs: &Vfs, ino: u64, body_sample: Option<&[u8]>) -> String {
    if let Ok(raw) = vfs.getxattr(ino, OsStr::new(omni_vfs::tree::MIME)) {
        if let Ok(s) = std::str::from_utf8(raw.as_ref()) {
            if let Some(clean) = sanitize_header_value(s) {
                return clean;
            }
        }
    }
    if let Some(bytes) = body_sample {
        if bytes.starts_with(b"#!/") {
            return "text/x-shellscript; charset=utf-8".to_string();
        }
        if std::str::from_utf8(bytes).is_ok() {
            return "text/plain; charset=utf-8".to_string();
        }
    }
    "application/octet-stream".to_string()
}

fn make_etag(vfs: &Vfs, attr: &Attr, size_override: Option<u64>) -> String {
    let size = size_override.unwrap_or(attr.size);
    let mtime_secs = attr
        .modified
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!(
        "\"g{}-i{}-s{}-m{}\"",
        vfs.generation(),
        attr.ino,
        size,
        mtime_secs
    )
}

struct ParsedRequest {
    method: String,
    target: String,
    version: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    suppress_body: bool,
}

impl HttpResponse {
    fn simple(status: u16, reason: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
            body: body.into(),
            suppress_body: false,
        }
    }

    fn method_not_allowed() -> Self {
        Self {
            status: 405,
            reason: "Method Not Allowed",
            headers: vec![("Allow".into(), WEBDAV_ALLOW_HEADER.into())],
            body: Vec::new(),
            suppress_body: false,
        }
    }

    async fn write_to(&self, stream: &mut TcpStream, keep_alive: bool) -> std::io::Result<()> {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nServer: omni-mcp-webdav\r\nConnection: {}\r\nContent-Length: {}\r\n",
            self.status,
            self.reason,
            if keep_alive { "keep-alive" } else { "close" },
            self.body.len()
        );
        for (k, v) in &self.headers {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).await?;
        if !self.suppress_body && !self.body.is_empty() {
            stream.write_all(&self.body).await?;
        }
        stream.flush().await
    }
}

enum ReadReqError {
    Eof,
    BadRequest(&'static str),
    HeadersTooLarge,
    PayloadTooLarge,
}

async fn read_http_request(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    max_header_bytes: usize,
    max_body_bytes: usize,
) -> Result<ParsedRequest, ReadReqError> {
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let end = pos + 4;
            if end > max_header_bytes {
                return Err(ReadReqError::HeadersTooLarge);
            }
            break end;
        }
        if buf.len() >= max_header_bytes {
            return Err(ReadReqError::HeadersTooLarge);
        }
        let mut chunk = [0u8; 4096];
        let n = match tokio::time::timeout(WEBDAV_IDLE_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => return Err(ReadReqError::Eof),
            Ok(Ok(n)) => n,
            Ok(Err(_)) | Err(_) => return Err(ReadReqError::Eof),
        };
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_bytes = &buf[..header_end - 4];
    let header_str =
        std::str::from_utf8(header_bytes).map_err(|_| ReadReqError::BadRequest("Invalid UTF-8"))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or(ReadReqError::BadRequest("Missing request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(ReadReqError::BadRequest("Missing method"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or(ReadReqError::BadRequest("Missing target"))?
        .to_string();
    let version = parts
        .next()
        .ok_or(ReadReqError::BadRequest("Missing HTTP version"))?
        .to_string();
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return Err(ReadReqError::BadRequest("Malformed request line"));
    }

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once(':')
            .ok_or(ReadReqError::BadRequest("Malformed header"))?;
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if key == "content-length" {
            if let Some(prev) = headers.get("content-length") {
                if prev != &val {
                    return Err(ReadReqError::BadRequest("Conflicting Content-Length"));
                }
            }
        }
        headers.insert(key, val);
    }

    // Consume headers from persistent connection buffer.
    buf.drain(..header_end);

    let has_te = headers.contains_key("transfer-encoding");
    if has_te && headers.contains_key("content-length") {
        return Err(ReadReqError::BadRequest(
            "Both Transfer-Encoding and Content-Length present",
        ));
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    if has_te && !is_chunked {
        return Err(ReadReqError::BadRequest("Unsupported Transfer-Encoding"));
    }

    let body = if is_chunked {
        read_chunked_body(stream, buf, max_body_bytes).await?
    } else if let Some(cl_str) = headers.get("content-length") {
        let cl: usize = cl_str
            .trim()
            .parse()
            .map_err(|_| ReadReqError::BadRequest("Invalid Content-Length"))?;
        if cl > max_body_bytes {
            return Err(ReadReqError::PayloadTooLarge);
        }
        while buf.len() < cl {
            let mut chunk = [0u8; 8192];
            let n = match tokio::time::timeout(WEBDAV_IDLE_TIMEOUT, stream.read(&mut chunk)).await {
                Ok(Ok(0)) => return Err(ReadReqError::Eof),
                Ok(Ok(n)) => n,
                Ok(Err(_)) | Err(_) => return Err(ReadReqError::Eof),
            };
            buf.extend_from_slice(&chunk[..n]);
        }
        buf.drain(..cl).collect()
    } else {
        Vec::new()
    };

    Ok(ParsedRequest {
        method,
        target,
        version,
        headers,
        body,
    })
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    max_body_bytes: usize,
) -> Result<Vec<u8>, ReadReqError> {
    let mut out = Vec::new();
    loop {
        let crlf = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                if pos > 1024 {
                    return Err(ReadReqError::BadRequest("Chunk size line too long"));
                }
                break pos;
            }
            if buf.len() > 1024 {
                return Err(ReadReqError::BadRequest("Chunk size line too long"));
            }
            let mut tmp = [0u8; 2048];
            let n = match tokio::time::timeout(WEBDAV_IDLE_TIMEOUT, stream.read(&mut tmp)).await {
                Ok(Ok(0)) => return Err(ReadReqError::Eof),
                Ok(Ok(n)) => n,
                Ok(Err(_)) | Err(_) => return Err(ReadReqError::Eof),
            };
            buf.extend_from_slice(&tmp[..n]);
        };
        let size_line = std::str::from_utf8(&buf[..crlf])
            .map_err(|_| ReadReqError::BadRequest("Invalid chunk size"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_line, 16)
            .map_err(|_| ReadReqError::BadRequest("Invalid hex chunk size"))?;
        buf.drain(..crlf + 2);

        if chunk_len == 0 {
            // Drain trailer lines ending in CRLF.
            loop {
                if buf.starts_with(b"\r\n") {
                    buf.drain(..2);
                    return Ok(out);
                }
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    buf.drain(..pos + 4);
                    return Ok(out);
                }
                if buf.len() > 8192 {
                    return Err(ReadReqError::BadRequest("Chunk trailers too large"));
                }
                let mut tmp = [0u8; 1024];
                let n = match tokio::time::timeout(WEBDAV_IDLE_TIMEOUT, stream.read(&mut tmp)).await
                {
                    Ok(Ok(0)) => return Err(ReadReqError::Eof),
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) | Err(_) => return Err(ReadReqError::Eof),
                };
                buf.extend_from_slice(&tmp[..n]);
            }
        }

        if out.len().saturating_add(chunk_len) > max_body_bytes {
            return Err(ReadReqError::PayloadTooLarge);
        }
        let needed = chunk_len + 2;
        while buf.len() < needed {
            let mut tmp = [0u8; 8192];
            let n = match tokio::time::timeout(WEBDAV_IDLE_TIMEOUT, stream.read(&mut tmp)).await {
                Ok(Ok(0)) => return Err(ReadReqError::Eof),
                Ok(Ok(n)) => n,
                Ok(Err(_)) | Err(_) => return Err(ReadReqError::Eof),
            };
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(ReadReqError::BadRequest("Missing CRLF after chunk"));
        }
        out.extend_from_slice(&buf[..chunk_len]);
        buf.drain(..needed);
    }
}

async fn handle_connection(mut stream: TcpStream, vfs: Arc<Vfs>, config: Arc<WebDavConfig>) {
    let mut buf = Vec::with_capacity(4096);
    loop {
        let req = match read_http_request(
            &mut stream,
            &mut buf,
            config.max_header_bytes,
            config.max_body_bytes,
        )
        .await
        {
            Ok(req) => req,
            Err(ReadReqError::Eof) => break,
            Err(ReadReqError::BadRequest(msg)) => {
                let resp = HttpResponse::simple(400, "Bad Request", msg.as_bytes());
                let _ = resp.write_to(&mut stream, false).await;
                break;
            }
            Err(ReadReqError::HeadersTooLarge) => {
                let resp = HttpResponse::simple(
                    431,
                    "Request Header Fields Too Large",
                    b"Request headers too large".to_vec(),
                );
                let _ = resp.write_to(&mut stream, false).await;
                break;
            }
            Err(ReadReqError::PayloadTooLarge) => {
                let resp = HttpResponse::simple(
                    413,
                    "Payload Too Large",
                    b"Request body exceeds limit".to_vec(),
                );
                let _ = resp.write_to(&mut stream, false).await;
                break;
            }
        };

        let conn_hdr = req
            .headers
            .get("connection")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let keep_alive = if req.version == "HTTP/1.0" {
            conn_hdr.contains("keep-alive")
        } else {
            !conn_hdr.contains("close")
        };

        let resp = dispatch_webdav_request(&vfs, &config, &req).await;
        if resp.write_to(&mut stream, keep_alive).await.is_err() || !keep_alive {
            break;
        }
    }
}

fn is_loopback_host_header(raw_host: &str) -> bool {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let host_only = if let Some(rest) = trimmed.strip_prefix('[') {
        match rest.split_once(']') {
            Some((ipv6, suffix)) if suffix.is_empty() || suffix.starts_with(':') => ipv6,
            _ => return false,
        }
    } else {
        match trimmed.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => h,
            Some(_) => return false,
            None => trimmed,
        }
    };
    host_only.eq_ignore_ascii_case("localhost")
        || host_only == "127.0.0.1"
        || host_only == "::1"
        || host_only
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

async fn dispatch_webdav_request(
    vfs: &Arc<Vfs>,
    config: &WebDavConfig,
    req: &ParsedRequest,
) -> HttpResponse {
    if let Some(host) = req.headers.get("host") {
        if !is_loopback_host_header(host) {
            return HttpResponse::simple(403, "Forbidden", b"Non-loopback Host rejected".to_vec());
        }
    }
    match req.method.as_str() {
        "OPTIONS" => HttpResponse {
            status: 200,
            reason: "OK",
            headers: vec![
                ("DAV".into(), "1".into()),
                ("Allow".into(), WEBDAV_ALLOW_HEADER.into()),
                ("MS-Author-Via".into(), "DAV".into()),
            ],
            body: Vec::new(),
            suppress_body: false,
        },
        "PUT" | "DELETE" | "MKCOL" | "COPY" | "MOVE" | "PROPPATCH" | "LOCK" | "UNLOCK"
        | "PATCH" => HttpResponse::method_not_allowed(),
        "PROPFIND" => handle_propfind(vfs, req),
        "GET" => handle_get_or_head(vfs, req, false).await,
        "HEAD" => handle_get_or_head(vfs, req, true).await,
        "POST" => handle_post_exec(vfs, config, req).await,
        _ => HttpResponse::method_not_allowed(),
    }
}

fn resolve_validated_segments(vfs: &Vfs, segments: &[String]) -> Result<u64, FsError> {
    if segments.is_empty() {
        return Ok(omni_vfs::ROOT);
    }
    let joined = segments.join("/");
    vfs.resolve_path(&joined)
}

fn append_propfind_response(
    xml: &mut String,
    vfs: &Vfs,
    segments: &[String],
    display_name: &str,
    attr: &Attr,
) {
    let is_dir = attr.kind == FileKind::Directory;
    let href = build_href(segments, is_dir);
    let etag = make_etag(vfs, attr, None);
    let last_modified = format_http_date(attr.modified);
    let creation_date = format_iso8601_utc(attr.timestamp);

    xml.push_str("  <D:response>\n");
    xml.push_str("    <D:href>");
    xml.push_str(&xml_escape(&href));
    xml.push_str("</D:href>\n");
    xml.push_str("    <D:propstat>\n");
    xml.push_str("      <D:prop>\n");
    xml.push_str("        <D:displayname>");
    xml.push_str(&xml_escape(display_name));
    xml.push_str("</D:displayname>\n");
    if is_dir {
        xml.push_str("        <D:resourcetype><D:collection/></D:resourcetype>\n");
    } else {
        xml.push_str("        <D:resourcetype/>\n");
        xml.push_str("        <D:getcontentlength>");
        xml.push_str(&attr.size.to_string());
        xml.push_str("</D:getcontentlength>\n");
        let ctype = content_type_for_node(vfs, attr.ino, None);
        xml.push_str("        <D:getcontenttype>");
        xml.push_str(&xml_escape(&ctype));
        xml.push_str("</D:getcontenttype>\n");
    }
    xml.push_str("        <D:getetag>");
    xml.push_str(&xml_escape(&etag));
    xml.push_str("</D:getetag>\n");
    xml.push_str("        <D:getlastmodified>");
    xml.push_str(&xml_escape(&last_modified));
    xml.push_str("</D:getlastmodified>\n");
    xml.push_str("        <D:creationdate>");
    xml.push_str(&xml_escape(&creation_date));
    xml.push_str("</D:creationdate>\n");
    xml.push_str("      </D:prop>\n");
    xml.push_str("      <D:status>HTTP/1.1 200 OK</D:status>\n");
    xml.push_str("    </D:propstat>\n");
    xml.push_str("  </D:response>\n");
}

fn handle_propfind(vfs: &Vfs, req: &ParsedRequest) -> HttpResponse {
    let segments = match decode_and_validate_path(&req.target) {
        Ok(s) => s,
        Err((code, reason)) => return HttpResponse::simple(code, reason, reason.as_bytes()),
    };

    let depth: u8 = match req
        .headers
        .get("depth")
        .map(|s| s.trim().to_ascii_lowercase())
    {
        None => 1,
        Some(ref d) if d == "0" => 0,
        Some(ref d) if d == "1" => 1,
        Some(ref d) if d == "infinity" => {
            return HttpResponse {
                status: 403,
                reason: "Forbidden",
                headers: vec![(
                    "Content-Type".into(),
                    "application/xml; charset=\"utf-8\"".into(),
                )],
                body: b"<?xml version=\"1.0\" encoding=\"utf-8\"?><D:error xmlns:D=\"DAV:\"><D:propfind-finite-depth/></D:error>".to_vec(),
                suppress_body: false,
            };
        }
        Some(_) => {
            return HttpResponse::simple(400, "Bad Request", b"Invalid Depth header".to_vec());
        }
    };

    let ino = match resolve_validated_segments(vfs, &segments) {
        Ok(i) => i,
        Err(FsError::NotFound | FsError::NotDirectory) => {
            return HttpResponse::simple(404, "Not Found", b"Not Found".to_vec());
        }
        Err(_) => {
            return HttpResponse::simple(500, "Internal Server Error", b"VFS error".to_vec());
        }
    };

    let attr = match vfs.attr(ino, None) {
        Ok(a) => a,
        Err(_) => return HttpResponse::simple(404, "Not Found", b"Not Found".to_vec()),
    };

    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n",
    );
    let display_name = segments.last().map(String::as_str).unwrap_or("/");
    append_propfind_response(&mut xml, vfs, &segments, display_name, &attr);

    if depth == 1 && attr.kind == FileKind::Directory {
        if let Ok(entries) = vfs.readdir(ino, 0) {
            for entry in entries {
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                if let Ok(child_attr) = vfs.attr(entry.ino, None) {
                    let mut child_segs = segments.clone();
                    child_segs.push(entry.name.clone());
                    append_propfind_response(&mut xml, vfs, &child_segs, &entry.name, &child_attr);
                }
            }
        }
    }

    xml.push_str("</D:multistatus>\n");
    HttpResponse {
        status: 207,
        reason: "Multi-Status",
        headers: vec![
            (
                "Content-Type".into(),
                "application/xml; charset=\"utf-8\"".into(),
            ),
            ("DAV".into(), "1".into()),
        ],
        body: xml.into_bytes(),
        suppress_body: false,
    }
}

async fn handle_get_or_head(vfs: &Vfs, req: &ParsedRequest, is_head: bool) -> HttpResponse {
    let segments = match decode_and_validate_path(&req.target) {
        Ok(s) => s,
        Err((code, reason)) => return HttpResponse::simple(code, reason, reason.as_bytes()),
    };

    let ino = match resolve_validated_segments(vfs, &segments) {
        Ok(i) => i,
        Err(FsError::NotFound | FsError::NotDirectory) => {
            return HttpResponse::simple(404, "Not Found", b"Not Found".to_vec());
        }
        Err(_) => {
            return HttpResponse::simple(500, "Internal Server Error", b"VFS error".to_vec());
        }
    };

    let attr = match vfs.attr(ino, None) {
        Ok(a) => a,
        Err(_) => return HttpResponse::simple(404, "Not Found", b"Not Found".to_vec()),
    };

    if attr.kind == FileKind::Directory {
        let mut html = String::from("<!DOCTYPE html><html><body><ul>\n");
        if let Ok(entries) = vfs.readdir(ino, 0) {
            for entry in entries {
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                let mut child_segs = segments.clone();
                child_segs.push(entry.name.clone());
                let href = build_href(&child_segs, entry.kind == FileKind::Directory);
                let suffix = if entry.kind == FileKind::Directory {
                    "/"
                } else {
                    ""
                };
                html.push_str(&format!(
                    "<li><a href=\"{}\">{}{}</a></li>\n",
                    xml_escape(&href),
                    xml_escape(&entry.name),
                    suffix
                ));
            }
        }
        html.push_str("</ul></body></html>\n");
        return HttpResponse {
            status: 200,
            reason: "OK",
            headers: vec![
                ("Content-Type".into(), "text/html; charset=utf-8".into()),
                ("ETag".into(), make_etag(vfs, &attr, None)),
                ("Last-Modified".into(), format_http_date(attr.modified)),
                ("Cache-Control".into(), "no-cache".into()),
            ],
            body: html.into_bytes(),
            suppress_body: is_head,
        };
    }

    let opened = match vfs.open(ino).await {
        Ok(o) => o,
        Err(FsError::NotFound) => {
            return HttpResponse::simple(404, "Not Found", b"Not Found".to_vec());
        }
        Err(FsError::TooManyOpenFiles | FsError::SnapshotBudget) => {
            return HttpResponse::simple(
                503,
                "Service Unavailable",
                b"VFS open budget exhausted".to_vec(),
            );
        }
        Err(_) => {
            return HttpResponse::simple(500, "Internal Server Error", b"VFS open failed".to_vec());
        }
    };

    let opened_attr = vfs.attr(ino, Some(opened.fh)).unwrap_or(attr);
    let mut bytes = Vec::with_capacity((opened_attr.size as usize).min(1024 * 1024));
    let mut offset = 0u64;
    let mut read_failed = false;
    loop {
        match vfs.read(ino, opened.fh, offset, 65536) {
            Ok(chunk) => {
                let slice = chunk.as_ref();
                if slice.is_empty() {
                    break;
                }
                bytes.extend_from_slice(slice);
                offset = offset.saturating_add(slice.len() as u64);
            }
            Err(_) => {
                read_failed = true;
                break;
            }
        }
    }
    vfs.release(ino, opened.fh);
    if read_failed {
        return HttpResponse::simple(500, "Internal Server Error", b"VFS read failed".to_vec());
    }

    global_vfs_metrics()
        .reads_total
        .fetch_add(1, Ordering::Relaxed);

    let total_len = bytes.len() as u64;
    let ctype = content_type_for_node(vfs, ino, Some(&bytes));
    let etag = make_etag(vfs, &opened_attr, Some(total_len));
    let last_mod = format_http_date(opened_attr.modified);

    if let Some(range_hdr) = req.headers.get("range") {
        match parse_byte_range(range_hdr, total_len) {
            Some((start, end_inclusive)) => {
                let slice = bytes[start as usize..=end_inclusive as usize].to_vec();
                return HttpResponse {
                    status: 206,
                    reason: "Partial Content",
                    headers: vec![
                        ("Content-Type".into(), ctype),
                        ("Accept-Ranges".into(), "bytes".into()),
                        (
                            "Content-Range".into(),
                            format!("bytes {start}-{end_inclusive}/{total_len}"),
                        ),
                        ("ETag".into(), etag),
                        ("Last-Modified".into(), last_mod),
                        ("Cache-Control".into(), "no-cache".into()),
                    ],
                    body: slice,
                    suppress_body: is_head,
                };
            }
            None => {
                return HttpResponse {
                    status: 416,
                    reason: "Range Not Satisfiable",
                    headers: vec![
                        ("Content-Range".into(), format!("bytes */{total_len}")),
                        ("Accept-Ranges".into(), "bytes".into()),
                        ("ETag".into(), etag),
                    ],
                    body: Vec::new(),
                    suppress_body: true,
                };
            }
        }
    }

    HttpResponse {
        status: 200,
        reason: "OK",
        headers: vec![
            ("Content-Type".into(), ctype),
            ("Accept-Ranges".into(), "bytes".into()),
            ("ETag".into(), etag),
            ("Last-Modified".into(), last_mod),
            ("Cache-Control".into(), "no-cache".into()),
        ],
        body: bytes,
        suppress_body: is_head,
    }
}

async fn handle_post_exec(
    vfs: &Arc<Vfs>,
    config: &WebDavConfig,
    req: &ParsedRequest,
) -> HttpResponse {
    let segments = match decode_and_validate_path(&req.target) {
        Ok(s) => s,
        Err((code, reason)) => return HttpResponse::simple(code, reason, reason.as_bytes()),
    };

    // Only `POST /.omni/exec/<tool_path...>` is accepted; all other POST routes are 405.
    if segments.len() < 3 || segments[0] != ".omni" || segments[1] != "exec" {
        return HttpResponse::method_not_allowed();
    }

    let expected_token = match config.exec_token.as_deref() {
        Some(t) if !t.is_empty() => t,
        _ => {
            return HttpResponse::simple(
                403,
                "Forbidden",
                b"Tool execution over WebDAV is disabled".to_vec(),
            );
        }
    };

    let provided_token = req.headers.get("authorization").and_then(|v| {
        let trimmed = v.trim();
        if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            Some(trimmed[7..].trim())
        } else {
            None
        }
    });

    match provided_token {
        Some(tok) if constant_time_eq(tok.as_bytes(), expected_token.as_bytes()) => {}
        _ => {
            return HttpResponse {
                status: 401,
                reason: "Unauthorized",
                headers: vec![
                    (
                        "WWW-Authenticate".into(),
                        "Bearer realm=\"omni-vfs-webdav\"".into(),
                    ),
                    (
                        "Content-Type".into(),
                        "application/json; charset=utf-8".into(),
                    ),
                ],
                body: b"{\"error\":\"unauthorized\"}".to_vec(),
                suppress_body: false,
            };
        }
    }

    let tool_segs = &segments[2..];
    let candidate_path = tool_segs.join("/");
    let resolved_path = if vfs.resolve_path(&candidate_path).is_ok() {
        candidate_path
    } else if !candidate_path.starts_with("tools/") {
        let prefixed = format!("tools/{candidate_path}");
        if vfs.resolve_path(&prefixed).is_ok() {
            prefixed
        } else {
            return HttpResponse::simple(404, "Not Found", b"Tool not found".to_vec());
        }
    } else {
        return HttpResponse::simple(404, "Not Found", b"Tool not found".to_vec());
    };

    let mut args = if req.body.is_empty() {
        VfsJsonValue::object()
    } else {
        match VfsJsonValue::parse_slice(&req.body) {
            Ok(v) if v.is_object() => v,
            Ok(_) => {
                return HttpResponse::simple(
                    400,
                    "Bad Request",
                    b"Request body must be a JSON object".to_vec(),
                );
            }
            Err(_) => {
                return HttpResponse::simple(400, "Bad Request", b"Invalid JSON body".to_vec());
            }
        }
    };

    let mut projection: Option<Vec<String>> = req.headers.get("x-omni-project").and_then(|hdr| {
        let fields: Vec<String> = hdr
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if fields.is_empty() {
            None
        } else {
            Some(fields)
        }
    });
    if projection.is_none() {
        if let Some(arr) = args.get("_projection").and_then(|v| v.as_array()) {
            let fields: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .filter(|s| !s.is_empty())
                .collect();
            if !fields.is_empty() {
                projection = Some(fields);
            }
        }
    }
    args.remove("_projection");

    let timeout = req
        .headers
        .get("x-omni-timeout-ms")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis);

    match vfs
        .exec_tool_path(&resolved_path, args, timeout, projection)
        .await
    {
        Ok(out) => {
            let (status_hdr, ctype) = match out.status {
                ToolStatus::Json => ("json", "application/json; charset=utf-8"),
                ToolStatus::Text => ("text", "text/plain; charset=utf-8"),
                ToolStatus::Error => ("error", "application/json; charset=utf-8"),
            };
            HttpResponse {
                status: 200,
                reason: "OK",
                headers: vec![
                    ("Content-Type".into(), ctype.into()),
                    ("X-Omni-Tool-Status".into(), status_hdr.into()),
                ],
                body: out.bytes,
                suppress_body: false,
            }
        }
        Err(FsError::NotFound) => {
            HttpResponse::simple(404, "Not Found", b"Tool not found".to_vec())
        }
        Err(FsError::NotTool | FsError::IsDirectory) => HttpResponse::simple(
            400,
            "Bad Request",
            b"Target path is not an executable tool".to_vec(),
        ),
        Err(e) => HttpResponse::simple(
            500,
            "Internal Server Error",
            format!("Tool execution error: {e}").into_bytes(),
        ),
    }
}

/// Prints platform-specific mount instructions (macOS `mount_webdav` and Windows `net use`).
pub fn print_webdav_mount_banner(
    base_url: &str,
    exec_token: Option<&str>,
    mount_target: Option<&str>,
    node_count: usize,
) {
    let mac_dir = mount_target.unwrap_or("/tmp/omni-vfs");
    let win_drive = mount_target
        .filter(|s| s.len() == 2 && s.ends_with(':'))
        .unwrap_or("Z:");
    println!(
        "[omni-webdav] Read-only VFS WebDAV server listening at {base_url}/ ({node_count} nodes)"
    );
    if let Some(tok) = exec_token {
        println!("[omni-webdav] Ephemeral exec token (keep secret): {tok}");
        println!(
            "[omni-webdav] Invoke tools: curl -X POST -H \"Authorization: Bearer {tok}\" -H \"Content-Type: application/json\" -d '{{}}' {base_url}/.omni/exec/tools/<name>"
        );
    }
    println!(
        "[omni-webdav] macOS mount:   mkdir -p {mac_dir} && mount_webdav {base_url}/ {mac_dir}"
    );
    println!(
        "[omni-webdav] Windows mount: Start-Service WebClient; net use {win_drive} {base_url}/"
    );
    println!("[omni-webdav] Press Ctrl-C to stop.");
}
