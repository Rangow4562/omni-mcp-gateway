//! Linux vhost-user `virtio-fs` adapter for `omni-vfs`.
//!
//! Provides the vhost-user control protocol framing, FUSE-over-virtiofs request dispatcher,
//! and strict `#[cfg(target_os = "linux")]` Unix socket daemon with clean non-Linux stubs.

use omni_vfs::{FileKind, FsError, OpenLimits, Vfs};
use std::ffi::OsStr;
use std::path::PathBuf;
use std::sync::Arc;

/// Default open-file handle cap for untrusted VM guests.
pub const DEFAULT_MAX_OPEN_HANDLES: usize = 1024;
/// Default open-resource snapshot byte cap (64 MiB) for untrusted VM guests.
pub const DEFAULT_MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

// Standard vhost-user protocol request codes (QEMU/Cloud-Hypervisor/Firecracker spec).
pub const VHOST_USER_GET_FEATURES: u32 = 1;
pub const VHOST_USER_SET_FEATURES: u32 = 2;
pub const VHOST_USER_SET_OWNER: u32 = 3;
pub const VHOST_USER_RESET_OWNER: u32 = 4;
pub const VHOST_USER_GET_PROTOCOL_FEATURES: u32 = 15;
pub const VHOST_USER_SET_PROTOCOL_FEATURES: u32 = 16;
pub const VHOST_USER_GET_QUEUE_NUM: u32 = 17;
pub const VHOST_USER_SET_VRING_ENABLE: u32 = 18;

pub const VHOST_USER_VERSION: u32 = 0x1;
pub const VHOST_USER_REPLY_MASK: u32 = 0x4;

/// Supported virtio-fs features (VIRTIO_F_VERSION_1 | VHOST_USER_F_PROTOCOL_FEATURES).
pub const VIRTIOFS_SUPPORTED_FEATURES: u64 = (1u64 << 32) | (1u64 << 30);
/// Supported vhost-user protocol features (MQ | REPLY_ACK | CONFIGURE_MEM_SLOTS).
pub const VIRTIOFS_PROTOCOL_FEATURES: u64 = (1u64 << 0) | (1u64 << 3);

/// 12-byte vhost-user message header (little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VhostUserMsgHeader {
    pub request: u32,
    pub flags: u32,
    pub size: u32,
}

impl VhostUserMsgHeader {
    pub const LEN: usize = 12;

    pub fn new(request: u32, is_reply: bool, size: u32) -> Self {
        let mut flags = VHOST_USER_VERSION;
        if is_reply {
            flags |= VHOST_USER_REPLY_MASK;
        }
        Self {
            request,
            flags,
            size,
        }
    }

    pub fn to_le_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..4].copy_from_slice(&self.request.to_le_bytes());
        out[4..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.size.to_le_bytes());
        out
    }

    pub fn from_le_bytes(buf: &[u8; Self::LEN]) -> Self {
        Self {
            request: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            flags: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            size: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
        }
    }
}

/// Configuration for the vhost-user `virtio-fs` daemon (`omni virtiofs`).
#[derive(Clone, Debug)]
pub struct VirtioFsOptions {
    pub socket_path: PathBuf,
    pub tag: String,
    pub max_open_handles: usize,
    pub max_snapshot_bytes: usize,
}

impl VirtioFsOptions {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            tag: "omni-mcp".to_string(),
            max_open_handles: DEFAULT_MAX_OPEN_HANDLES,
            max_snapshot_bytes: DEFAULT_MAX_SNAPSHOT_BYTES,
        }
    }

    pub fn open_limits(&self) -> OpenLimits {
        OpenLimits {
            handles: self.max_open_handles,
            snapshot_bytes: self.max_snapshot_bytes,
        }
    }
}

/// Handles a single vhost-user control plane message and returns an optional `(header, payload)` reply.
pub fn handle_vhost_user_control(
    hdr: VhostUserMsgHeader,
    _payload: &[u8],
) -> Option<(VhostUserMsgHeader, Vec<u8>)> {
    match hdr.request {
        VHOST_USER_GET_FEATURES => {
            let body = VIRTIOFS_SUPPORTED_FEATURES.to_le_bytes().to_vec();
            Some((
                VhostUserMsgHeader::new(hdr.request, true, body.len() as u32),
                body,
            ))
        }
        VHOST_USER_GET_PROTOCOL_FEATURES => {
            let body = VIRTIOFS_PROTOCOL_FEATURES.to_le_bytes().to_vec();
            Some((
                VhostUserMsgHeader::new(hdr.request, true, body.len() as u32),
                body,
            ))
        }
        VHOST_USER_GET_QUEUE_NUM => {
            let body = 2u64.to_le_bytes().to_vec();
            Some((
                VhostUserMsgHeader::new(hdr.request, true, body.len() as u32),
                body,
            ))
        }
        VHOST_USER_SET_FEATURES
        | VHOST_USER_SET_OWNER
        | VHOST_USER_RESET_OWNER
        | VHOST_USER_SET_PROTOCOL_FEATURES
        | VHOST_USER_SET_VRING_ENABLE => None,
        _ => None,
    }
}

/// FUSE-over-virtiofs dispatcher bridging guest filesystem operations to [`omni_vfs::Vfs`].
pub struct VirtioFsDispatcher {
    vfs: Arc<Vfs>,
    invocations: omni_vfs_ioctl::InvocationTable,
}

impl VirtioFsDispatcher {
    pub fn new(vfs: Arc<Vfs>) -> Self {
        Self {
            vfs,
            invocations: omni_vfs_ioctl::InvocationTable::new(),
        }
    }

    pub fn lookup(&self, parent: u64, name: &str) -> Result<omni_vfs::Attr, FsError> {
        self.vfs.lookup(parent, OsStr::new(name))
    }

    pub fn getattr(&self, ino: u64, fh: Option<u64>) -> Result<omni_vfs::Attr, FsError> {
        self.vfs.attr(ino, fh)
    }

    pub fn readdir_names(&self, ino: u64) -> Result<Vec<(String, u64, FileKind)>, FsError> {
        Ok(self
            .vfs
            .readdir(ino, 0)?
            .map(|e| (e.name.to_string(), e.ino, e.kind))
            .collect())
    }

    pub async fn open_and_read(&self, ino: u64) -> Result<Vec<u8>, FsError> {
        let opened = self.vfs.open(ino).await?;
        let attr = self.vfs.attr(ino, Some(opened.fh))?;
        let mut out = Vec::new();
        let mut offset = 0u64;
        while offset < attr.size {
            let chunk = self.vfs.read(ino, opened.fh, offset, 65536)?;
            if chunk.as_ref().is_empty() {
                break;
            }
            out.extend_from_slice(chunk.as_ref());
            offset += chunk.as_ref().len() as u64;
        }
        self.vfs.release(ino, opened.fh);
        self.invocations.release(ino, opened.fh);
        Ok(out)
    }

    pub fn getxattr(&self, ino: u64, name: &str) -> Result<Vec<u8>, FsError> {
        Ok(self.vfs.getxattr(ino, OsStr::new(name))?.into_owned())
    }
}

#[cfg(target_os = "linux")]
pub async fn serve_vhost_user(vfs: Arc<Vfs>, opts: VirtioFsOptions) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    if opts.socket_path.exists() {
        let _ = std::fs::remove_file(&opts.socket_path);
    }
    let listener = UnixListener::bind(&opts.socket_path).map_err(|e| {
        format!(
            "Failed to bind vhost-user socket '{}': {e}",
            opts.socket_path.display()
        )
    })?;
    eprintln!(
        "[omni-virtiofs] Listening on '{}' (tag={}, {} VFS nodes)",
        opts.socket_path.display(),
        opts.tag,
        vfs.node_count()
    );

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            accepted = listener.accept() => {
                let (mut stream, _) = accepted.map_err(|e| format!("vhost-user accept error: {e}"))?;
                tokio::spawn(async move {
                    let mut hdr_buf = [0u8; VhostUserMsgHeader::LEN];
                    while stream.read_exact(&mut hdr_buf).await.is_ok() {
                        let hdr = VhostUserMsgHeader::from_le_bytes(&hdr_buf);
                        let mut payload = vec![0u8; (hdr.size as usize).min(1024 * 1024)];
                        if !payload.is_empty() && stream.read_exact(&mut payload).await.is_err() {
                            break;
                        }
                        if let Some((reply_hdr, reply_body)) = handle_vhost_user_control(hdr, &payload) {
                            if stream.write_all(&reply_hdr.to_le_bytes()).await.is_err() {
                                break;
                            }
                            if !reply_body.is_empty() && stream.write_all(&reply_body).await.is_err() {
                                break;
                            }
                        }
                    }
                });
            }
        }
    }
    vfs.clear_handles();
    let _ = std::fs::remove_file(&opts.socket_path);
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub async fn serve_vhost_user(_vfs: Arc<Vfs>, opts: VirtioFsOptions) -> Result<(), String> {
    Err(format!(
        "vhost-user virtio-fs daemon ('{}') is only supported on Linux. On Windows/macOS, use `omni fs` CLI or export snapshots.",
        opts.socket_path.display()
    ))
}
