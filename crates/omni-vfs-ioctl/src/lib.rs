//! Linux ioctl tool invocation bridge shared by `omni-fusefs` and `omni-virtiofs`.
//!
//! Uses target-gated Linux FFI (`#[cfg(target_os = "linux")]`) with clean non-Linux stubs so
//! `--all-features` builds and tests cleanly on Windows, macOS, and Linux.

use omni_vfs::json::JsonValue;
use omni_vfs::{FsError, ToolOutput, ToolStatus, Vfs};
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Linux ioctl magic byte (`'M'`) matching `mcpfs-ioctl`.
pub const IOCTL_MAGIC: u8 = b'M';
pub const IOCTL_CMD_WRITE_INPUT: u32 = 0x4008_4D01;
pub const IOCTL_CMD_EXEC: u32 = 0xC008_4D02;
pub const IOCTL_CMD_READ_OUTPUT: u32 = 0x8008_4D03;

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
        let (raw_input, projection) = {
            let mut guard = self.sessions.lock().unwrap();
            let entry = guard.entry((ino, fh)).or_default();
            (std::mem::take(&mut entry.input), entry.projection.take())
        };
        let args = if raw_input.is_empty() {
            JsonValue::object()
        } else {
            JsonValue::parse_slice(&raw_input).map_err(|_| FsError::Io)?
        };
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

/// Invokes a mounted tool executable via Linux ioctl (`#[cfg(target_os = "linux")]`).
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
        if let Ok(mut parsed) = JsonValue::parse_slice(&payload) {
            if parsed.is_object() {
                parsed.insert(
                    "_projection",
                    JsonValue::Array(fields.iter().cloned().map(JsonValue::from).collect()),
                );
                payload = parsed.to_string_compact().into_bytes();
            }
        }
    }

    #[repr(C)]
    struct IoctlSlice {
        ptr: u64,
        len: u64,
    }

    let write_req = IoctlSlice {
        ptr: payload.as_ptr() as u64,
        len: payload.len() as u64,
    };
    // SAFETY: `fd` is a valid open file descriptor on the FUSE/virtiofs mount and `write_req`
    // points to `payload` which remains alive for the duration of the synchronous ioctl call.
    let rc = unsafe { libc::ioctl(fd, IOCTL_CMD_WRITE_INPUT as libc::c_ulong, &write_req) };
    if rc < 0 {
        return Err(format!(
            "ioctl WRITE_INPUT failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let mut status_code: u64 = 0;
    // SAFETY: `status_code` is valid stack storage for the kernel ioctl output.
    let rc = unsafe { libc::ioctl(fd, IOCTL_CMD_EXEC as libc::c_ulong, &mut status_code) };
    if rc < 0 {
        return Err(format!(
            "ioctl EXEC failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let mut out_buf = vec![0u8; 64 * 1024];
    let mut read_req = IoctlSlice {
        ptr: out_buf.as_mut_ptr() as u64,
        len: out_buf.len() as u64,
    };
    // SAFETY: `out_buf` is valid writable memory of length `read_req.len`.
    let rc = unsafe { libc::ioctl(fd, IOCTL_CMD_READ_OUTPUT as libc::c_ulong, &mut read_req) };
    if rc < 0 {
        return Err(format!(
            "ioctl READ_OUTPUT failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let written = (read_req.len as usize).min(out_buf.len());
    out_buf.truncate(written);
    let status = match status_code {
        1 => ToolStatus::Error,
        2 => ToolStatus::Text,
        _ => ToolStatus::Json,
    };
    Ok(ToolOutput {
        bytes: out_buf,
        status,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn invoke_mounted_tool(
    tool_path: &Path,
    _input_bytes: &[u8],
    _projection: Option<&[String]>,
) -> Result<ToolOutput, String> {
    Err(format!(
        "Linux ioctl tool invocation for '{}' is only supported on Linux. Use `omni fs exec` on Windows/macOS.",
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
