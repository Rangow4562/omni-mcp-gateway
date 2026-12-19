//! Linux ioctl tool invocation bridge and portable FUSE 7.31 wire codec shared by
//! `omni-fusefs`, `omni-virtiofs`, and `omni-fs-helper`.
//!
//! Uses restricted inline 4 KiB chunk ioctl structs (`IoctlChunk`, 4104 bytes) so both
//! `/dev/fuse` and `virtio-fs` work without `FUSE_IOCTL_UNRESTRICTED`. All Linux kernel
//! syscalls are strictly gated behind `#[cfg(target_os = "linux")]` with clean non-Linux stubs.

pub mod fuse_wire;

use omni_vfs::json::JsonValue;
use omni_vfs::{FsError, ToolOutput, ToolStatus, Vfs};
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Linux ioctl magic byte (`'M'`).
pub const IOCTL_MAGIC: u8 = b'M';

/// Inline data payload length per restricted ioctl chunk (4 KiB).
pub const IOCTL_CHUNK_DATA_LEN: usize = 4096;
/// Total wire size of [`IoctlChunk`] (`len: u32` + `offset: u32` + `data: [u8; 4096]` = 4104 bytes).
pub const IOCTL_CHUNK_SIZE: usize = 8 + IOCTL_CHUNK_DATA_LEN;
/// Total wire size of [`IoctlExecResult`] (`status: u32` + `total_len: u32` = 8 bytes).
pub const IOCTL_EXEC_RESULT_SIZE: usize = 8;

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> u32 {
    (dir << 30) | ((size as u32) << 16) | ((ty as u32) << 8) | (nr as u32)
}

const fn iow(ty: u8, nr: u8, size: usize) -> u32 {
    ioc(IOC_WRITE, ty, nr, size)
}

const fn iowr(ty: u8, nr: u8, size: usize) -> u32 {
    ioc(IOC_READ | IOC_WRITE, ty, nr, size)
}

/// `_IOW('M', 1, 4104)` — streams an inline 4 KiB input chunk into the open tool handle.
pub const IOCTL_CMD_WRITE_INPUT: u32 = iow(IOCTL_MAGIC, 1, IOCTL_CHUNK_SIZE);
/// `_IOWR('M', 2, 8)` — executes the tool on the open handle and returns [`IoctlExecResult`].
pub const IOCTL_CMD_EXEC: u32 = iowr(IOCTL_MAGIC, 2, IOCTL_EXEC_RESULT_SIZE);
/// `_IOWR('M', 3, 4104)` — reads an inline 4 KiB output chunk starting at `chunk.offset`.
pub const IOCTL_CMD_READ_OUTPUT: u32 = iowr(IOCTL_MAGIC, 3, IOCTL_CHUNK_SIZE);

/// Restricted-ioctl inline 4 KiB transfer chunk (4104 bytes, little-endian wire layout).
#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoctlChunk {
    /// On `WRITE_INPUT`: number of valid input bytes in `data[..len]`.
    /// On `READ_OUTPUT` request: maximum bytes to read (clamped to `4096`).
    /// On `READ_OUTPUT` response: actual bytes copied into `data[..len]`.
    pub len: u32,
    /// Byte offset within the input or output stream.
    pub offset: u32,
    /// Inline 4 KiB payload buffer.
    pub data: [u8; IOCTL_CHUNK_DATA_LEN],
}

impl Default for IoctlChunk {
    fn default() -> Self {
        Self {
            len: 0,
            offset: 0,
            data: [0u8; IOCTL_CHUNK_DATA_LEN],
        }
    }
}

impl IoctlChunk {
    pub fn to_le_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(IOCTL_CHUNK_SIZE);
        out.extend_from_slice(&self.len.to_le_bytes());
        out.extend_from_slice(&self.offset.to_le_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < IOCTL_CHUNK_SIZE {
            return None;
        }
        let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let offset = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let mut data = [0u8; IOCTL_CHUNK_DATA_LEN];
        data.copy_from_slice(&buf[8..IOCTL_CHUNK_SIZE]);
        Some(Self { len, offset, data })
    }
}

/// 8-byte execution summary returned by `IOCTL_CMD_EXEC`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoctlExecResult {
    /// `0` = `ToolStatus::Json`, `1` = `ToolStatus::Error`, `2` = `ToolStatus::Text`.
    pub status: u32,
    /// Total output byte length available via `IOCTL_CMD_READ_OUTPUT`.
    pub total_len: u32,
}

impl IoctlExecResult {
    pub fn to_le_bytes(self) -> [u8; IOCTL_EXEC_RESULT_SIZE] {
        let mut out = [0u8; IOCTL_EXEC_RESULT_SIZE];
        out[0..4].copy_from_slice(&self.status.to_le_bytes());
        out[4..8].copy_from_slice(&self.total_len.to_le_bytes());
        out
    }

    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < IOCTL_EXEC_RESULT_SIZE {
            return None;
        }
        Some(Self {
            status: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            total_len: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
        })
    }

    pub fn tool_status(self) -> ToolStatus {
        match self.status {
            1 => ToolStatus::Error,
            2 => ToolStatus::Text,
            _ => ToolStatus::Json,
        }
    }

    pub fn status_code_from(status: ToolStatus) -> u32 {
        match status {
            ToolStatus::Json => 0,
            ToolStatus::Error => 1,
            ToolStatus::Text => 2,
        }
    }
}

const _: () = assert!(std::mem::size_of::<IoctlChunk>() == IOCTL_CHUNK_SIZE);
const _: () = assert!(std::mem::size_of::<IoctlExecResult>() == IOCTL_EXEC_RESULT_SIZE);

/// Per-file-handle invocation buffer held by kernel adapters (`omni-fusefs`, `omni-virtiofs`).
#[derive(Default)]
pub struct InvocationTable {
    sessions: Mutex<HashMap<(u64, u64), InvocationBuffer>>,
}

#[derive(Default)]
struct InvocationBuffer {
    input: Vec<u8>,
    projection: Option<Vec<String>>,
    output: Option<ToolOutput>,
}

impl InvocationTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn append_input(&self, ino: u64, fh: u64, chunk: &[u8]) -> Result<(), FsError> {
        let mut guard = self.sessions.lock().unwrap();
        let entry = guard.entry((ino, fh)).or_default();
        if entry.input.len().saturating_add(chunk.len()) > omni_vfs::MAX_TOOL_INPUT {
            return Err(FsError::Io);
        }
        entry.input.extend_from_slice(chunk);
        Ok(())
    }

    /// Streams an input chunk at `offset`. When `offset == 0`, any prior pending input/output
    /// buffer on `(ino, fh)` is reset so handles can be cleanly reused.
    pub fn append_input_at(
        &self,
        ino: u64,
        fh: u64,
        offset: usize,
        chunk: &[u8],
    ) -> Result<(), FsError> {
        let mut guard = self.sessions.lock().unwrap();
        let entry = guard.entry((ino, fh)).or_default();
        if offset == 0 {
            entry.input.clear();
            entry.output = None;
        } else if offset != entry.input.len() {
            return Err(FsError::Io);
        }
        if entry.input.len().saturating_add(chunk.len()) > omni_vfs::MAX_TOOL_INPUT {
            return Err(FsError::Io);
        }
        entry.input.extend_from_slice(chunk);
        Ok(())
    }

    pub fn set_projection(&self, ino: u64, fh: u64, fields: Option<Vec<String>>) {
        let mut guard = self.sessions.lock().unwrap();
        guard.entry((ino, fh)).or_default().projection = fields;
    }

    pub async fn execute(
        &self,
        vfs: &Arc<Vfs>,
        ino: u64,
        fh: u64,
        timeout: Option<Duration>,
    ) -> Result<ToolOutput, FsError> {
        let (raw_input, mut projection) = {
            let mut guard = self.sessions.lock().unwrap();
            let entry = guard.entry((ino, fh)).or_default();
            (std::mem::take(&mut entry.input), entry.projection.take())
        };
        let mut args = if raw_input.is_empty() {
            JsonValue::object()
        } else {
            JsonValue::parse_slice(&raw_input).map_err(|_| FsError::Io)?
        };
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

        let output = vfs
            .invoke_with_options(ino, fh, args, timeout, projection)
            .await?;
        self.sessions
            .lock()
            .unwrap()
            .entry((ino, fh))
            .or_default()
            .output = Some(output.clone());
        Ok(output)
    }

    pub fn read_output(&self, ino: u64, fh: u64, offset: usize, max_len: usize) -> Option<Vec<u8>> {
        let guard = self.sessions.lock().unwrap();
        let out = guard.get(&(ino, fh))?.output.as_ref()?;
        let start = offset.min(out.bytes.len());
        let end = start.saturating_add(max_len).min(out.bytes.len());
        Some(out.bytes[start..end].to_vec())
    }

    pub fn release(&self, ino: u64, fh: u64) {
        self.sessions.lock().unwrap().remove(&(ino, fh));
    }

    pub fn clear(&self) {
        self.sessions.lock().unwrap().clear();
    }
}

/// Formats a [`ToolOutput`] for CLI stdout/stderr printing (`--pretty` support).
pub fn format_tool_output(output: &ToolOutput, pretty: bool) -> (String, i32) {
    let raw = String::from_utf8_lossy(&output.bytes).into_owned();
    let rendered = match output.status {
        ToolStatus::Text => JsonValue::parse(&raw)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or(raw),
        ToolStatus::Json | ToolStatus::Error => {
            if pretty {
                JsonValue::parse(&raw)
                    .map(|v| v.to_string_pretty())
                    .unwrap_or(raw)
            } else {
                raw
            }
        }
    };
    let exit_code = if output.status == ToolStatus::Error {
        1
    } else {
        0
    };
    (rendered, exit_code)
}

/// Invokes a mounted tool executable via restricted inline 4 KiB Linux ioctl chunks
/// (`#[cfg(target_os = "linux")]`).
#[cfg(target_os = "linux")]
pub fn invoke_mounted_tool(
    tool_path: &Path,
    input_bytes: &[u8],
    projection: Option<&[String]>,
) -> Result<ToolOutput, String> {
    use std::fs::File;
    use std::os::unix::io::AsRawFd;

    let file = File::open(tool_path)
        .map_err(|e| format!("failed to open mounted tool '{}': {e}", tool_path.display()))?;
    let fd = file.as_raw_fd();

    let mut payload = input_bytes.to_vec();
    if let Some(fields) = projection {
        let parsed_opt = if payload.is_empty() {
            Some(JsonValue::object())
        } else {
            JsonValue::parse_slice(&payload).ok()
        };
        if let Some(mut parsed) = parsed_opt {
            if parsed.is_object() {
                parsed.insert(
                    "_projection",
                    JsonValue::Array(fields.iter().cloned().map(JsonValue::from).collect()),
                );
                payload = parsed.to_string_compact().into_bytes();
            }
        }
    }
    if payload.len() > omni_vfs::MAX_TOOL_INPUT {
        return Err(format!(
            "tool input ({} bytes) exceeds MAX_TOOL_INPUT ({})",
            payload.len(),
            omni_vfs::MAX_TOOL_INPUT
        ));
    }

    if payload.is_empty() {
        let write_chunk = IoctlChunk::default();
        // SAFETY: `fd` is a valid open file descriptor on the FUSE/virtiofs mount and
        // `write_chunk` is a 4104-byte `#[repr(C)]` struct matching `IOCTL_CMD_WRITE_INPUT`.
        let rc = unsafe { libc::ioctl(fd, IOCTL_CMD_WRITE_INPUT as libc::Ioctl, &write_chunk) };
        if rc < 0 {
            return Err(format!(
                "ioctl WRITE_INPUT failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    } else {
        let mut offset = 0usize;
        for slice in payload.chunks(IOCTL_CHUNK_DATA_LEN) {
            let mut write_chunk = IoctlChunk {
                len: slice.len() as u32,
                offset: offset as u32,
                data: [0u8; IOCTL_CHUNK_DATA_LEN],
            };
            write_chunk.data[..slice.len()].copy_from_slice(slice);
            // SAFETY: `fd` is a valid open file descriptor on the FUSE/virtiofs mount and
            // `write_chunk` matches `_IOW('M', 1, 4104)` inline layout.
            let rc = unsafe { libc::ioctl(fd, IOCTL_CMD_WRITE_INPUT as libc::Ioctl, &write_chunk) };
            if rc < 0 {
                return Err(format!(
                    "ioctl WRITE_INPUT failed at offset {offset}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            offset += slice.len();
        }
    }

    let mut exec_res = IoctlExecResult::default();
    // SAFETY: `exec_res` is a valid 8-byte `#[repr(C)]` struct matching `_IOWR('M', 2, 8)`.
    let rc = unsafe { libc::ioctl(fd, IOCTL_CMD_EXEC as libc::Ioctl, &mut exec_res) };
    if rc < 0 {
        return Err(format!(
            "ioctl EXEC failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let expected_len = (exec_res.total_len as usize).min(16 * 1024 * 1024);
    let mut out_buf = Vec::with_capacity(expected_len);
    let mut read_offset: u32 = 0;
    while out_buf.len() < expected_len {
        let mut read_chunk = IoctlChunk {
            len: IOCTL_CHUNK_DATA_LEN as u32,
            offset: read_offset,
            data: [0u8; IOCTL_CHUNK_DATA_LEN],
        };
        // SAFETY: `read_chunk` is valid writable 4104-byte storage matching `_IOWR('M', 3, 4104)`.
        let rc = unsafe { libc::ioctl(fd, IOCTL_CMD_READ_OUTPUT as libc::Ioctl, &mut read_chunk) };
        if rc < 0 {
            return Err(format!(
                "ioctl READ_OUTPUT failed at offset {read_offset}: {}",
                std::io::Error::last_os_error()
            ));
        }
        let n = (read_chunk.len as usize).min(IOCTL_CHUNK_DATA_LEN);
        if n == 0 {
            break;
        }
        out_buf.extend_from_slice(&read_chunk.data[..n]);
        read_offset = read_offset.saturating_add(n as u32);
    }

    Ok(ToolOutput {
        bytes: out_buf,
        status: exec_res.tool_status(),
    })
}

#[cfg(not(target_os = "linux"))]
pub fn invoke_mounted_tool(
    tool_path: &Path,
    _input_bytes: &[u8],
    _projection: Option<&[String]>,
) -> Result<ToolOutput, String> {
    Err(format!(
        "Linux ioctl tool invocation for '{}' is only supported on Linux. Use `omni fs exec` or `omni fs serve-webdav` on Windows/macOS.",
        tool_path.display()
    ))
}

/// Shared CLI helper entrypoint invoked by both `omni __vfs-helper` and standalone `omni-fs-helper`.
pub fn run_helper_cli(args: &[OsString]) -> i32 {
    let args = if args.first().and_then(|s| s.to_str()) == Some("__vfs-helper") {
        &args[1..]
    } else {
        args
    };
    if args.is_empty() {
        eprintln!("Usage: omni-fs-helper <invoke|search> ...");
        return 2;
    }
    let cmd = args[0].to_string_lossy();
    match cmd.as_ref() {
        "search" => {
            if args.len() < 2 {
                eprintln!("Usage: omni-fs-helper search <script_path> [args...]");
                return 2;
            }
            let script_path = Path::new(&args[1]);
            match omni_vfs::search::run(script_path, &args[2..]) {
                Ok(_) => 0,
                Err(e) => {
                    eprintln!("omni-fs-helper search error: {e}");
                    2
                }
            }
        }
        "invoke" => {
            if args.len() < 2 {
                eprintln!(
                    "Usage: omni-fs-helper invoke <tool_path> [--pretty] [--omni-project f1,f2] [args...]"
                );
                return 2;
            }
            let tool_path = Path::new(&args[1]);
            let mut pretty = false;
            let mut rest: Vec<OsString> = Vec::new();
            let mut idx = 2;
            while idx < args.len() {
                if args[idx] == "--pretty" && rest.is_empty() {
                    pretty = true;
                } else {
                    rest.push(args[idx].clone());
                }
                idx += 1;
            }
            let parsed = match omni_vfs::tool::input_with_projection(&rest) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("omni-fs-helper input error: {e}");
                    return 2;
                }
            };
            match invoke_mounted_tool(tool_path, &parsed.arguments, parsed.projection.as_deref()) {
                Ok(out) => {
                    let (rendered, code) = format_tool_output(&out, pretty);
                    println!("{rendered}");
                    code
                }
                Err(e) => {
                    eprintln!("omni-fs-helper invoke error: {e}");
                    1
                }
            }
        }
        other => {
            eprintln!("Unknown omni-fs-helper command '{other}'");
            2
        }
    }
}
