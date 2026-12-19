//! Linux vhost-user `virtio-fs` adapter for `omni-vfs` (P0-1).
//!
//! Provides the vhost-user control protocol framing (including mandatory `REPLY_ACK` handling
//! on `VHOST_USER_NEED_REPLY_MASK`), shared `fuse_wire` dispatch, and a live `#[cfg(target_os = "linux")]`
//! Unix socket daemon with `SCM_RIGHTS` fd reception, `SET_MEM_TABLE` RAII `mmap`/`munmap`,
//! and per-queue split-virtqueue workers (`hiprio=0`, `request=1`).

use omni_vfs::{FileKind, FsError, OpenLimits, Vfs};
use std::ffi::OsStr;
use std::path::PathBuf;
use std::sync::Arc;

/// Default open-file handle cap for untrusted VM guests.
pub const DEFAULT_MAX_OPEN_HANDLES: usize = 1024;
/// Default open-resource snapshot byte cap (64 MiB) for untrusted VM guests.
pub const DEFAULT_MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

// Standard vhost-user protocol request codes (QEMU / Cloud-Hypervisor / Firecracker spec).
pub const VHOST_USER_GET_FEATURES: u32 = 1;
pub const VHOST_USER_SET_FEATURES: u32 = 2;
pub const VHOST_USER_SET_OWNER: u32 = 3;
pub const VHOST_USER_RESET_OWNER: u32 = 4;
pub const VHOST_USER_SET_MEM_TABLE: u32 = 5;
pub const VHOST_USER_SET_VRING_NUM: u32 = 8;
pub const VHOST_USER_SET_VRING_ADDR: u32 = 9;
pub const VHOST_USER_SET_VRING_BASE: u32 = 10;
pub const VHOST_USER_GET_VRING_BASE: u32 = 11;
pub const VHOST_USER_SET_VRING_KICK: u32 = 12;
pub const VHOST_USER_SET_VRING_CALL: u32 = 13;
pub const VHOST_USER_SET_VRING_ERR: u32 = 14;
pub const VHOST_USER_GET_PROTOCOL_FEATURES: u32 = 15;
pub const VHOST_USER_SET_PROTOCOL_FEATURES: u32 = 16;
pub const VHOST_USER_GET_QUEUE_NUM: u32 = 17;
pub const VHOST_USER_SET_VRING_ENABLE: u32 = 18;

pub const VHOST_USER_VERSION: u32 = 0x1;
pub const VHOST_USER_REPLY_MASK: u32 = 0x4;
/// Master sets this flag when expecting an 8-byte `u64` `REPLY_ACK` on `SET_*` messages.
pub const VHOST_USER_NEED_REPLY_MASK: u32 = 0x8;
/// Bit 8 in `SET_VRING_{KICK,CALL,ERR}` payload indicating no fd is passed.
pub const VHOST_USER_VRING_NOFD_MASK: u64 = 0x100;
/// Low 8 bits in `SET_VRING_{KICK,CALL,ERR}` payload carrying queue index.
pub const VHOST_USER_VRING_IDX_MASK: u64 = 0xFF;

// VirtIO 1.1 split-virtqueue descriptor flags.
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_DESC_F_INDIRECT: u16 = 4;

/// Supported virtio-fs features (`VIRTIO_F_VERSION_1` | `VHOST_USER_F_PROTOCOL_FEATURES`).
pub const VIRTIOFS_SUPPORTED_FEATURES: u64 = (1u64 << 32) | (1u64 << 30);
/// Supported vhost-user protocol features (`MQ` | `REPLY_ACK`).
pub const VIRTIOFS_PROTOCOL_FEATURES: u64 = (1u64 << 0) | (1u64 << 3);

/// Number of virtio-fs queues (`0` = hiprio, `1` = request).
pub const VIRTIOFS_QUEUE_NUM: usize = 2;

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

    pub fn with_need_reply(mut self) -> Self {
        self.flags |= VHOST_USER_NEED_REPLY_MASK;
        self
    }

    pub fn needs_reply(&self) -> bool {
        (self.flags & VHOST_USER_NEED_REPLY_MASK) != 0
    }

    pub fn reply_ack(request: u32, status: u64) -> (Self, Vec<u8>) {
        let body = status.to_le_bytes().to_vec();
        (Self::new(request, true, body.len() as u32), body)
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
///
/// Honors `VHOST_USER_NEED_REPLY_MASK` (`0x8`) by returning a `0u64` `REPLY_ACK` on all `SET_*`
/// messages so QEMU / Cloud-Hypervisor masters never deadlock waiting for acknowledgements.
pub fn handle_vhost_user_control(
    hdr: VhostUserMsgHeader,
    payload: &[u8],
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
            let body = (VIRTIOFS_QUEUE_NUM as u64).to_le_bytes().to_vec();
            Some((
                VhostUserMsgHeader::new(hdr.request, true, body.len() as u32),
                body,
            ))
        }
        VHOST_USER_GET_VRING_BASE => {
            let idx = if payload.len() >= 4 {
                u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
            } else {
                0
            };
            let mut body = Vec::with_capacity(8);
            body.extend_from_slice(&idx.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            Some((VhostUserMsgHeader::new(hdr.request, true, 8), body))
        }
        VHOST_USER_SET_FEATURES
        | VHOST_USER_SET_OWNER
        | VHOST_USER_RESET_OWNER
        | VHOST_USER_SET_MEM_TABLE
        | VHOST_USER_SET_VRING_NUM
        | VHOST_USER_SET_VRING_ADDR
        | VHOST_USER_SET_VRING_BASE
        | VHOST_USER_SET_VRING_KICK
        | VHOST_USER_SET_VRING_CALL
        | VHOST_USER_SET_VRING_ERR
        | VHOST_USER_SET_PROTOCOL_FEATURES
        | VHOST_USER_SET_VRING_ENABLE => {
            if hdr.needs_reply() {
                Some(VhostUserMsgHeader::reply_ack(hdr.request, 0))
            } else {
                None
            }
        }
        _ => {
            if hdr.needs_reply() {
                Some(VhostUserMsgHeader::reply_ack(hdr.request, 1))
            } else {
                None
            }
        }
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

    /// Dispatches a raw FUSE 7.31 binary frame through the shared portable codec.
    pub async fn dispatch_fuse_frame(&self, frame: &[u8]) -> Option<Vec<u8>> {
        omni_vfs_ioctl::fuse_wire::dispatch_fuse_frame(&self.vfs, &self.invocations, frame).await
    }
}

#[cfg(target_os = "linux")]
mod linux_vhost {
    use super::*;
    use omni_vfs_ioctl::fuse_wire::dispatch_fuse_frame;
    use omni_vfs_ioctl::InvocationTable;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::atomic::{AtomicU16, Ordering};
    use tokio::io::unix::AsyncFd;
    use tokio::io::{AsyncWriteExt, Interest};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::signal::unix::{signal, SignalKind};
    use tokio::sync::watch;

    const MAX_MEM_REGIONS: usize = 32;
    const MAX_VHOST_PAYLOAD: usize = 1024 * 1024;
    const MAX_FUSE_REQ_BYTES: usize = 2 * 1024 * 1024;

    struct GuestMemoryRegion {
        guest_phys_addr: u64,
        memory_size: u64,
        userspace_addr: u64,
        mmap_offset: usize,
        mmap_ptr: *mut u8,
        mmap_len: usize,
    }

    // SAFETY: `mmap_ptr` refers to `MAP_SHARED` guest RAM backed by memfd/shm and is only
    // accessed with explicit bounds checks and atomic ring indices.
    unsafe impl Send for GuestMemoryRegion {}
    // SAFETY: See above.
    unsafe impl Sync for GuestMemoryRegion {}

    impl Drop for GuestMemoryRegion {
        fn drop(&mut self) {
            if !self.mmap_ptr.is_null() && self.mmap_len > 0 {
                // SAFETY: `mmap_ptr` and `mmap_len` were produced by a matching `libc::mmap` call.
                unsafe {
                    libc::munmap(self.mmap_ptr.cast(), self.mmap_len);
                }
            }
        }
    }

    struct GuestMemory {
        regions: Vec<GuestMemoryRegion>,
    }

    impl GuestMemory {
        fn from_set_mem_table(payload: &[u8], fds: Vec<OwnedFd>) -> Result<Self, String> {
            if payload.len() < 8 {
                return Err("SET_MEM_TABLE payload too short".to_string());
            }
            let nregions =
                u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
            if nregions == 0 || nregions > MAX_MEM_REGIONS {
                return Err(format!("SET_MEM_TABLE invalid nregions={nregions}"));
            }
            let expected_len = 8usize
                .checked_add(nregions.checked_mul(32).ok_or("nregions overflow")?)
                .ok_or("payload len overflow")?;
            if payload.len() < expected_len {
                return Err("SET_MEM_TABLE truncated region descriptors".to_string());
            }
            if fds.len() != nregions {
                return Err(format!(
                    "SET_MEM_TABLE expected {nregions} SCM_RIGHTS fds, received {}",
                    fds.len()
                ));
            }

            let mut regions = Vec::with_capacity(nregions);
            for (i, fd) in fds.into_iter().enumerate() {
                let off = 8 + i * 32;
                let guest_phys_addr = u64::from_le_bytes(payload[off..off + 8].try_into().unwrap());
                let memory_size =
                    u64::from_le_bytes(payload[off + 8..off + 16].try_into().unwrap());
                let userspace_addr =
                    u64::from_le_bytes(payload[off + 16..off + 24].try_into().unwrap());
                let mmap_offset_u64 =
                    u64::from_le_bytes(payload[off + 24..off + 32].try_into().unwrap());

                if memory_size == 0 {
                    return Err(format!("SET_MEM_TABLE region {i} has zero size"));
                }
                guest_phys_addr
                    .checked_add(memory_size)
                    .ok_or("guest_phys_addr overflow")?;
                userspace_addr
                    .checked_add(memory_size)
                    .ok_or("userspace_addr overflow")?;
                let total_u64 = mmap_offset_u64
                    .checked_add(memory_size)
                    .ok_or("mmap_offset + memory_size overflow")?;
                let mmap_len =
                    usize::try_from(total_u64).map_err(|_| "mmap_len overflows usize")?;
                let mmap_offset =
                    usize::try_from(mmap_offset_u64).map_err(|_| "mmap_offset overflows usize")?;

                // Verify backing file size >= mmap_offset + memory_size to prevent SIGBUS on access.
                // SAFETY: `libc::stat` is a plain C struct; zero-initialization is portable.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: `fd` is a valid shared-memory file descriptor and `st` is writable.
                if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } < 0 {
                    return Err(format!(
                        "SET_MEM_TABLE fstat failed for region {i}: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                if st.st_size < 0 || (st.st_size as u64) < total_u64 {
                    return Err(format!(
                        "SET_MEM_TABLE region {i} backing fd too small (file_size={}, required={total_u64})",
                        st.st_size
                    ));
                }

                // SAFETY: `fd` is a valid shared memory file descriptor received via SCM_RIGHTS
                // and `mmap_len > 0` has been overflow- and backing-size-checked.
                let ptr = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        mmap_len,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_SHARED,
                        fd.as_raw_fd(),
                        0,
                    )
                };
                if ptr == libc::MAP_FAILED {
                    return Err(format!(
                        "SET_MEM_TABLE mmap failed for region {i}: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                // `fd` is closed automatically here; Linux keeps the mapping alive until `munmap`.
                regions.push(GuestMemoryRegion {
                    guest_phys_addr,
                    memory_size,
                    userspace_addr,
                    mmap_offset,
                    mmap_ptr: ptr.cast::<u8>(),
                    mmap_len,
                });
            }
            Ok(Self { regions })
        }

        fn gpa_ptr(&self, gpa: u64, len: usize) -> Option<*mut u8> {
            let len_u64 = u64::try_from(len).ok()?;
            let end = gpa.checked_add(len_u64)?;
            for r in &self.regions {
                let r_end = r.guest_phys_addr.checked_add(r.memory_size)?;
                if gpa >= r.guest_phys_addr && end <= r_end {
                    let delta = usize::try_from(gpa - r.guest_phys_addr).ok()?;
                    let byte_off = r.mmap_offset.checked_add(delta)?;
                    if byte_off.checked_add(len)? <= r.mmap_len {
                        // SAFETY: `byte_off + len <= r.mmap_len` is verified above.
                        return Some(unsafe { r.mmap_ptr.add(byte_off) });
                    }
                }
            }
            None
        }

        fn hva_ptr(&self, hva: u64, len: usize) -> Option<*mut u8> {
            let len_u64 = u64::try_from(len).ok()?;
            let end = hva.checked_add(len_u64)?;
            for r in &self.regions {
                let r_end = r.userspace_addr.checked_add(r.memory_size)?;
                if hva >= r.userspace_addr && end <= r_end {
                    let delta = usize::try_from(hva - r.userspace_addr).ok()?;
                    let byte_off = r.mmap_offset.checked_add(delta)?;
                    if byte_off.checked_add(len)? <= r.mmap_len {
                        // SAFETY: `byte_off + len <= r.mmap_len` is verified above.
                        return Some(unsafe { r.mmap_ptr.add(byte_off) });
                    }
                }
            }
            None
        }

        fn read_gpa(&self, gpa: u64, len: usize) -> Option<Vec<u8>> {
            if len == 0 {
                return Some(Vec::new());
            }
            let ptr = self.gpa_ptr(gpa, len)?;
            let mut out = vec![0u8; len];
            // SAFETY: `ptr` is valid for `len` bytes inside an active `mmap` region.
            unsafe {
                std::ptr::copy_nonoverlapping(ptr, out.as_mut_ptr(), len);
            }
            Some(out)
        }

        fn write_gpa(&self, gpa: u64, data: &[u8]) -> bool {
            if data.is_empty() {
                return true;
            }
            let Some(ptr) = self.gpa_ptr(gpa, data.len()) else {
                return false;
            };
            // SAFETY: `ptr` is valid for `data.len()` writable bytes inside an active `mmap` region.
            unsafe {
                std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
            }
            true
        }
    }

    fn set_nonblocking(fd: RawFd) -> Result<(), String> {
        // SAFETY: `fd` is a valid open file descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(format!(
                "fcntl(F_GETFL): {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `fd` is valid and `O_NONBLOCK` is a standard flag.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(format!(
                "fcntl(F_SETFL): {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    #[allow(clippy::useless_conversion)]
    fn recv_chunk_with_fds(
        fd: RawFd,
        buf: &mut [u8],
        out_fds: &mut Vec<OwnedFd>,
    ) -> std::io::Result<usize> {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // Space for up to 32 `SCM_RIGHTS` file descriptors.
        // SAFETY: Pure size calculation for control buffer.
        let cmsg_space = unsafe {
            libc::CMSG_SPACE((MAX_MEM_REGIONS * std::mem::size_of::<RawFd>()) as u32) as usize
        };
        let mut cmsg_buf = vec![0u8; cmsg_space.max(256)];
        // SAFETY: Zero-initializing `msghdr` is portable across Linux glibc and musl.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1usize.try_into().unwrap();
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_buf.len().try_into().unwrap();

        // SAFETY: `fd` is an open Unix stream socket and `msg` points to live stack/heap buffers.
        let rc = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }

        // SAFETY: Walks received ancillary data headers within `cmsg_buf`.
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        while !cmsg.is_null() {
            // SAFETY: `cmsg` is non-null and within `cmsg_buf`.
            let hdr = unsafe { *cmsg };
            if hdr.cmsg_level == libc::SOL_SOCKET && hdr.cmsg_type == libc::SCM_RIGHTS {
                // SAFETY: `CMSG_LEN(0)` gives header offset before fd array.
                let hdr_len = unsafe { libc::CMSG_LEN(0) as usize };
                let total_len = usize::try_from(hdr.cmsg_len).unwrap_or(0);
                if total_len >= hdr_len {
                    let payload_bytes = total_len - hdr_len;
                    let fd_count = payload_bytes / std::mem::size_of::<RawFd>();
                    // SAFETY: `CMSG_DATA` points to the received `RawFd` array.
                    let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
                    for idx in 0..fd_count {
                        let mut raw_fd: RawFd = -1;
                        // SAFETY: Each fd lies within `payload_bytes` of `CMSG_DATA`.
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                data_ptr.add(idx * std::mem::size_of::<RawFd>()),
                                (&mut raw_fd as *mut RawFd).cast::<u8>(),
                                std::mem::size_of::<RawFd>(),
                            );
                        }
                        if raw_fd >= 0 {
                            // SAFETY: `raw_fd` was freshly transferred into this process via SCM_RIGHTS.
                            let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
                            if out_fds.len() < MAX_MEM_REGIONS * 2 {
                                out_fds.push(owned);
                            }
                        }
                    }
                }
            }
            // SAFETY: Advances to next control message header.
            cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
        }

        Ok(rc as usize)
    }

    async fn read_exact_with_fds(
        stream: &UnixStream,
        dest: &mut [u8],
        out_fds: &mut Vec<OwnedFd>,
    ) -> std::io::Result<()> {
        let mut filled = 0;
        while filled < dest.len() {
            stream.readable().await?;
            match stream.try_io(Interest::READABLE, || {
                recv_chunk_with_fds(stream.as_raw_fd(), &mut dest[filled..], out_fds)
            }) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "vhost-user peer closed connection",
                    ));
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn dup_fd_cloexec(fd: RawFd) -> Result<OwnedFd, String> {
        // SAFETY: `fd` is a valid open file descriptor; `F_DUPFD_CLOEXEC` creates an independent fd.
        let duped = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if duped < 0 {
            return Err(format!(
                "fcntl(F_DUPFD_CLOEXEC): {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `duped` was freshly allocated by `fcntl`.
        Ok(unsafe { OwnedFd::from_raw_fd(duped) })
    }

    struct VringState {
        num: u16,
        desc_user_addr: u64,
        avail_user_addr: u64,
        used_user_addr: u64,
        next_avail: Arc<AtomicU16>,
        enabled: bool,
        kick_fd: Option<OwnedFd>,
        call_fd: Arc<std::sync::Mutex<Option<Arc<OwnedFd>>>>,
        err_fd: Option<OwnedFd>,
        worker: Option<(watch::Sender<bool>, tokio::task::JoinHandle<()>)>,
    }

    impl Default for VringState {
        fn default() -> Self {
            Self {
                num: 0,
                desc_user_addr: 0,
                avail_user_addr: 0,
                used_user_addr: 0,
                next_avail: Arc::new(AtomicU16::new(0)),
                enabled: true,
                kick_fd: None,
                call_fd: Arc::new(std::sync::Mutex::new(None)),
                err_fd: None,
                worker: None,
            }
        }
    }

    impl VringState {
        fn stop_worker_now(&mut self) {
            if let Some((tx, handle)) = self.worker.take() {
                let _ = tx.send(true);
                handle.abort();
            }
        }

        async fn stop_worker(&mut self) {
            if let Some((tx, handle)) = self.worker.take() {
                let _ = tx.send(true);
                handle.abort();
                let _ = handle.await;
            }
        }

        async fn maybe_start_worker(
            &mut self,
            mem: &Option<Arc<GuestMemory>>,
            vfs: &Arc<Vfs>,
            invocations: &Arc<InvocationTable>,
        ) {
            self.stop_worker().await;
            if !self.enabled || self.num == 0 || !self.num.is_power_of_two() {
                return;
            }
            if self.desc_user_addr == 0 || self.avail_user_addr == 0 || self.used_user_addr == 0 {
                return;
            }
            let Some(mem) = mem.clone() else {
                return;
            };
            let Some(ref kick_fd) = self.kick_fd else {
                return;
            };
            let Ok(worker_kick) = dup_fd_cloexec(kick_fd.as_raw_fd()) else {
                return;
            };
            if set_nonblocking(worker_kick.as_raw_fd()).is_err() {
                return;
            }
            // SAFETY: `worker_kick` is an `OwnedFd` uniquely owned by `AsyncFd` and remains valid,
            // open, and non-blocking for the entire lifetime of the registration.
            let Ok(kick_async) = (unsafe { AsyncFd::register(worker_kick) }) else {
                return;
            };

            let num = self.num;
            let desc_addr = self.desc_user_addr;
            let avail_addr = self.avail_user_addr;
            let used_addr = self.used_user_addr;
            let next_avail = self.next_avail.clone();
            let call_fd = self.call_fd.clone();
            let vfs_c = vfs.clone();
            let inv_c = invocations.clone();
            let (stop_tx, stop_rx) = watch::channel(false);

            let handle = tokio::spawn(async move {
                run_virtqueue_worker(
                    mem, num, desc_addr, avail_addr, used_addr, next_avail, kick_async, call_fd,
                    vfs_c, inv_c, stop_rx,
                )
                .await;
            });
            self.worker = Some((stop_tx, handle));
        }
    }

    fn signal_eventfd(fd: &OwnedFd) {
        let one: u64 = 1;
        // SAFETY: `fd` is a valid eventfd and `one` is valid 8-byte stack storage.
        let _ = unsafe {
            libc::write(
                fd.as_raw_fd(),
                (&one as *const u64).cast(),
                std::mem::size_of::<u64>(),
            )
        };
    }

    #[derive(Clone, Copy)]
    struct VringPtrs {
        desc: *mut u8,
        avail: *mut u8,
        used: *mut u8,
    }

    // SAFETY: `VringPtrs` are derived from `GuestMemory::hva_ptr` and only dereferenced while
    // the owning `Arc<GuestMemory>` remains alive inside `run_virtqueue_worker`.
    unsafe impl Send for VringPtrs {}
    // SAFETY: See above.
    unsafe impl Sync for VringPtrs {}

    #[allow(clippy::too_many_arguments)]
    async fn run_virtqueue_worker(
        mem: Arc<GuestMemory>,
        queue_size: u16,
        desc_user_addr: u64,
        avail_user_addr: u64,
        used_user_addr: u64,
        next_avail: Arc<AtomicU16>,
        kick_fd: AsyncFd<OwnedFd>,
        call_fd: Arc<std::sync::Mutex<Option<Arc<OwnedFd>>>>,
        vfs: Arc<Vfs>,
        invocations: Arc<InvocationTable>,
        mut stop_rx: watch::Receiver<bool>,
    ) {
        let qsize = queue_size as usize;
        let desc_bytes = qsize * 16;
        let avail_bytes = 6 + qsize * 2;
        let used_bytes = 6 + qsize * 8;

        let (Some(desc), Some(avail), Some(used)) = (
            mem.hva_ptr(desc_user_addr, desc_bytes),
            mem.hva_ptr(avail_user_addr, avail_bytes),
            mem.hva_ptr(used_user_addr, used_bytes),
        ) else {
            return;
        };
        // Verify 2-byte alignment required for `AtomicU16` references to `avail.idx` and `used.idx`.
        if ((avail as usize) & 1) != 0 || ((used as usize) & 1) != 0 {
            return;
        }
        let ptrs = VringPtrs { desc, avail, used };

        // Read initial used.idx from guest memory so restarts stay synchronized.
        // SAFETY: `ptrs.used + 2` is 2-byte aligned and inside validated `used_bytes`.
        let mut used_idx =
            unsafe { (&*(ptrs.used.add(2) as *const AtomicU16)).load(Ordering::Acquire) };

        // Process any chains already queued before entering the eventfd wait loop.
        process_available_chains(
            &mem,
            queue_size,
            ptrs,
            &next_avail,
            &mut used_idx,
            &call_fd,
            &vfs,
            &invocations,
        )
        .await;

        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                readable = kick_fd.readable() => {
                    let mut guard = match readable {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    let mut counter: u64 = 0;
                    // SAFETY: `kick_fd` is a valid non-blocking eventfd.
                    let n = unsafe {
                        libc::read(
                            kick_fd.get_ref().as_raw_fd(),
                            (&mut counter as *mut u64).cast(),
                            std::mem::size_of::<u64>(),
                        )
                    };
                    if n < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EAGAIN) {
                            guard.clear_ready();
                            continue;
                        }
                        if err.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        break;
                    }
                    guard.clear_ready();
                    process_available_chains(
                        &mem,
                        queue_size,
                        ptrs,
                        &next_avail,
                        &mut used_idx,
                        &call_fd,
                        &vfs,
                        &invocations,
                    )
                    .await;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn process_available_chains(
        mem: &Arc<GuestMemory>,
        queue_size: u16,
        ptrs: VringPtrs,
        next_avail: &Arc<AtomicU16>,
        used_idx: &mut u16,
        call_fd: &Arc<std::sync::Mutex<Option<Arc<OwnedFd>>>>,
        vfs: &Arc<Vfs>,
        invocations: &Arc<InvocationTable>,
    ) {
        let mask = queue_size - 1;
        let mut cur_avail = next_avail.load(Ordering::Relaxed);
        let mut signaled = false;

        loop {
            // SAFETY: `ptrs.avail + 2` is 2-byte aligned and within validated `avail_bytes`.
            let avail_idx =
                unsafe { (&*(ptrs.avail.add(2) as *const AtomicU16)).load(Ordering::Acquire) };
            if avail_idx == cur_avail {
                break;
            }

            let ring_slot = (cur_avail & mask) as usize;
            // SAFETY: `ptrs.avail + 4 + ring_slot * 2` lies within validated `avail_bytes`.
            let head = unsafe {
                std::ptr::read_unaligned(ptrs.avail.add(4 + ring_slot * 2) as *const u16)
            };
            cur_avail = cur_avail.wrapping_add(1);
            next_avail.store(cur_avail, Ordering::Release);

            // Walk descriptor chain with strict cycle cap (`steps < queue_size`).
            let mut req_buf = Vec::new();
            let mut write_descs: Vec<(u64, usize)> = Vec::new();
            let mut idx = head;
            let mut steps = 0u16;
            let mut valid_chain = true;
            let mut terminated = false;

            while steps < queue_size {
                if idx >= queue_size {
                    valid_chain = false;
                    break;
                }
                let d_off = (idx as usize) * 16;
                // SAFETY: `d_off + 16 <= queue_size * 16` was verified when obtaining `ptrs.desc`.
                let (addr, len, flags, next) = unsafe {
                    let base = ptrs.desc.add(d_off);
                    let addr = std::ptr::read_unaligned(base as *const u64);
                    let len = std::ptr::read_unaligned(base.add(8) as *const u32);
                    let flags = std::ptr::read_unaligned(base.add(12) as *const u16);
                    let next = std::ptr::read_unaligned(base.add(14) as *const u16);
                    (addr, len, flags, next)
                };

                if (flags & VRING_DESC_F_INDIRECT) != 0 {
                    valid_chain = false;
                    break;
                }
                if (flags & VRING_DESC_F_WRITE) == 0 {
                    // Per VirtIO 1.1 §2.6.5, all device-readable descriptors precede writable ones.
                    if !write_descs.is_empty() {
                        valid_chain = false;
                        break;
                    }
                    if req_buf.len().saturating_add(len as usize) > MAX_FUSE_REQ_BYTES {
                        valid_chain = false;
                        break;
                    }
                    let Some(chunk) = mem.read_gpa(addr, len as usize) else {
                        valid_chain = false;
                        break;
                    };
                    req_buf.extend_from_slice(&chunk);
                } else {
                    write_descs.push((addr, len as usize));
                }

                steps += 1;
                if (flags & VRING_DESC_F_NEXT) != 0 {
                    idx = next;
                } else {
                    terminated = true;
                    break;
                }
            }

            let mut total_written: u32 = 0;
            if valid_chain && terminated && !req_buf.is_empty() {
                if let Some(reply) = dispatch_fuse_frame(vfs, invocations, &req_buf).await {
                    let mut remaining = reply.as_slice();
                    for (gpa, cap) in &write_descs {
                        if remaining.is_empty() {
                            break;
                        }
                        let to_copy = remaining.len().min(*cap);
                        if !mem.write_gpa(*gpa, &remaining[..to_copy]) {
                            break;
                        }
                        total_written = total_written.saturating_add(to_copy as u32);
                        remaining = &remaining[to_copy..];
                    }
                }
            }

            let used_slot = (*used_idx & mask) as usize;
            let elem_off = 4 + used_slot * 8;
            // SAFETY: `elem_off + 8 <= used_bytes` was verified when obtaining `ptrs.used`.
            unsafe {
                let elem_ptr = ptrs.used.add(elem_off);
                std::ptr::write_unaligned(elem_ptr as *mut u32, head as u32);
                std::ptr::write_unaligned(elem_ptr.add(4) as *mut u32, total_written);
            }
            *used_idx = used_idx.wrapping_add(1);
            // SAFETY: `ptrs.used + 2` is 2-byte aligned; Release store publishes used ring entry.
            unsafe {
                (&*(ptrs.used.add(2) as *const AtomicU16)).store(*used_idx, Ordering::Release);
            }
            signaled = true;
        }

        if signaled {
            let guard = call_fd.lock().unwrap();
            if let Some(ref cfd) = *guard {
                signal_eventfd(cfd);
            }
        }
    }

    struct VhostSession {
        vfs: Arc<Vfs>,
        invocations: Arc<InvocationTable>,
        mem: Option<Arc<GuestMemory>>,
        queues: [VringState; VIRTIOFS_QUEUE_NUM],
    }

    impl VhostSession {
        fn new(vfs: Arc<Vfs>) -> Self {
            Self {
                vfs,
                invocations: Arc::new(InvocationTable::new()),
                mem: None,
                queues: [VringState::default(), VringState::default()],
            }
        }

        async fn reset_async(&mut self) {
            for q in &mut self.queues {
                q.stop_worker().await;
                *q = VringState::default();
            }
            self.mem = None;
            self.vfs.clear_handles();
            self.invocations.clear();
        }

        fn reset_now(&mut self) {
            for q in &mut self.queues {
                q.stop_worker_now();
                *q = VringState::default();
            }
            self.mem = None;
            self.vfs.clear_handles();
            self.invocations.clear();
        }

        async fn handle_message(
            &mut self,
            hdr: VhostUserMsgHeader,
            payload: &[u8],
            mut fds: Vec<OwnedFd>,
        ) -> Option<(VhostUserMsgHeader, Vec<u8>)> {
            match hdr.request {
                VHOST_USER_GET_FEATURES
                | VHOST_USER_GET_PROTOCOL_FEATURES
                | VHOST_USER_GET_QUEUE_NUM
                | VHOST_USER_SET_FEATURES
                | VHOST_USER_SET_OWNER
                | VHOST_USER_SET_PROTOCOL_FEATURES => handle_vhost_user_control(hdr, payload),

                VHOST_USER_RESET_OWNER => {
                    self.reset_async().await;
                    if hdr.needs_reply() {
                        Some(VhostUserMsgHeader::reply_ack(hdr.request, 0))
                    } else {
                        None
                    }
                }

                VHOST_USER_SET_MEM_TABLE => {
                    for q in &mut self.queues {
                        q.stop_worker().await;
                    }
                    let status = match GuestMemory::from_set_mem_table(payload, fds) {
                        Ok(mem) => {
                            self.mem = Some(Arc::new(mem));
                            for q in &mut self.queues {
                                q.maybe_start_worker(&self.mem, &self.vfs, &self.invocations)
                                    .await;
                            }
                            0u64
                        }
                        Err(e) => {
                            eprintln!("[omni-virtiofs] SET_MEM_TABLE rejected: {e}");
                            1u64
                        }
                    };
                    if hdr.needs_reply() {
                        Some(VhostUserMsgHeader::reply_ack(hdr.request, status))
                    } else {
                        None
                    }
                }

                VHOST_USER_SET_VRING_NUM => {
                    let status = if payload.len() >= 8 {
                        let idx = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
                        let num = u32::from_le_bytes(payload[4..8].try_into().unwrap());
                        if idx < VIRTIOFS_QUEUE_NUM
                            && num > 0
                            && num <= 32768
                            && num.is_power_of_two()
                        {
                            self.queues[idx].num = num as u16;
                            self.queues[idx]
                                .maybe_start_worker(&self.mem, &self.vfs, &self.invocations)
                                .await;
                            0
                        } else {
                            1
                        }
                    } else {
                        1
                    };
                    if hdr.needs_reply() {
                        Some(VhostUserMsgHeader::reply_ack(hdr.request, status))
                    } else {
                        None
                    }
                }

                VHOST_USER_SET_VRING_ADDR => {
                    let status = if payload.len() >= 40 {
                        let idx = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
                        let desc = u64::from_le_bytes(payload[8..16].try_into().unwrap());
                        let used = u64::from_le_bytes(payload[16..24].try_into().unwrap());
                        let avail = u64::from_le_bytes(payload[24..32].try_into().unwrap());
                        if idx < VIRTIOFS_QUEUE_NUM {
                            let q = &mut self.queues[idx];
                            q.desc_user_addr = desc;
                            q.used_user_addr = used;
                            q.avail_user_addr = avail;
                            q.maybe_start_worker(&self.mem, &self.vfs, &self.invocations)
                                .await;
                            0
                        } else {
                            1
                        }
                    } else {
                        1
                    };
                    if hdr.needs_reply() {
                        Some(VhostUserMsgHeader::reply_ack(hdr.request, status))
                    } else {
                        None
                    }
                }

                VHOST_USER_SET_VRING_BASE => {
                    let status = if payload.len() >= 8 {
                        let idx = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
                        let base = u32::from_le_bytes(payload[4..8].try_into().unwrap());
                        if idx < VIRTIOFS_QUEUE_NUM {
                            self.queues[idx]
                                .next_avail
                                .store(base as u16, Ordering::Release);
                            0
                        } else {
                            1
                        }
                    } else {
                        1
                    };
                    if hdr.needs_reply() {
                        Some(VhostUserMsgHeader::reply_ack(hdr.request, status))
                    } else {
                        None
                    }
                }

                VHOST_USER_GET_VRING_BASE => {
                    let idx = if payload.len() >= 4 {
                        u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize
                    } else {
                        0
                    };
                    let last_avail = if idx < VIRTIOFS_QUEUE_NUM {
                        self.queues[idx].stop_worker().await;
                        self.queues[idx].next_avail.load(Ordering::Acquire) as u32
                    } else {
                        0
                    };
                    let mut body = Vec::with_capacity(8);
                    body.extend_from_slice(&(idx as u32).to_le_bytes());
                    body.extend_from_slice(&last_avail.to_le_bytes());
                    Some((VhostUserMsgHeader::new(hdr.request, true, 8), body))
                }

                VHOST_USER_SET_VRING_KICK => {
                    let status = if payload.len() >= 8 {
                        let val = u64::from_le_bytes(payload[0..8].try_into().unwrap());
                        let idx = (val & VHOST_USER_VRING_IDX_MASK) as usize;
                        let nofd = (val & VHOST_USER_VRING_NOFD_MASK) != 0;
                        if idx < VIRTIOFS_QUEUE_NUM {
                            self.queues[idx].stop_worker().await;
                            self.queues[idx].kick_fd = if nofd || fds.is_empty() {
                                None
                            } else {
                                Some(fds.remove(0))
                            };
                            self.queues[idx]
                                .maybe_start_worker(&self.mem, &self.vfs, &self.invocations)
                                .await;
                            0
                        } else {
                            1
                        }
                    } else {
                        1
                    };
                    if hdr.needs_reply() {
                        Some(VhostUserMsgHeader::reply_ack(hdr.request, status))
                    } else {
                        None
                    }
                }

                VHOST_USER_SET_VRING_CALL => {
                    let status = if payload.len() >= 8 {
                        let val = u64::from_le_bytes(payload[0..8].try_into().unwrap());
                        let idx = (val & VHOST_USER_VRING_IDX_MASK) as usize;
                        let nofd = (val & VHOST_USER_VRING_NOFD_MASK) != 0;
                        if idx < VIRTIOFS_QUEUE_NUM {
                            let new_fd = if nofd || fds.is_empty() {
                                None
                            } else {
                                Some(Arc::new(fds.remove(0)))
                            };
                            *self.queues[idx].call_fd.lock().unwrap() = new_fd;
                            0
                        } else {
                            1
                        }
                    } else {
                        1
                    };
                    if hdr.needs_reply() {
                        Some(VhostUserMsgHeader::reply_ack(hdr.request, status))
                    } else {
                        None
                    }
                }

                VHOST_USER_SET_VRING_ERR => {
                    let status = if payload.len() >= 8 {
                        let val = u64::from_le_bytes(payload[0..8].try_into().unwrap());
                        let idx = (val & VHOST_USER_VRING_IDX_MASK) as usize;
                        let nofd = (val & VHOST_USER_VRING_NOFD_MASK) != 0;
                        if idx < VIRTIOFS_QUEUE_NUM {
                            self.queues[idx].err_fd = if nofd || fds.is_empty() {
                                None
                            } else {
                                Some(fds.remove(0))
                            };
                            0
                        } else {
                            1
                        }
                    } else {
                        1
                    };
                    if hdr.needs_reply() {
                        Some(VhostUserMsgHeader::reply_ack(hdr.request, status))
                    } else {
                        None
                    }
                }

                VHOST_USER_SET_VRING_ENABLE => {
                    let status = if payload.len() >= 8 {
                        let idx = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
                        let enable = u32::from_le_bytes(payload[4..8].try_into().unwrap()) != 0;
                        if idx < VIRTIOFS_QUEUE_NUM {
                            self.queues[idx].enabled = enable;
                            if !enable {
                                self.queues[idx].stop_worker().await;
                            } else if self.queues[idx].worker.is_none() {
                                self.queues[idx]
                                    .maybe_start_worker(&self.mem, &self.vfs, &self.invocations)
                                    .await;
                            }
                            0
                        } else {
                            1
                        }
                    } else {
                        1
                    };
                    if hdr.needs_reply() {
                        Some(VhostUserMsgHeader::reply_ack(hdr.request, status))
                    } else {
                        None
                    }
                }

                _ => {
                    if hdr.needs_reply() {
                        Some(VhostUserMsgHeader::reply_ack(hdr.request, 1))
                    } else {
                        None
                    }
                }
            }
        }
    }

    impl Drop for VhostSession {
        fn drop(&mut self) {
            self.reset_now();
        }
    }

    async fn serve_connection(mut stream: UnixStream, vfs: Arc<Vfs>) {
        let mut session = VhostSession::new(vfs);
        let mut hdr_buf = [0u8; VhostUserMsgHeader::LEN];

        loop {
            let mut fds = Vec::new();
            if read_exact_with_fds(&stream, &mut hdr_buf, &mut fds)
                .await
                .is_err()
            {
                break;
            }
            let hdr = VhostUserMsgHeader::from_le_bytes(&hdr_buf);
            if (hdr.size as usize) > MAX_VHOST_PAYLOAD {
                break;
            }
            let mut payload = vec![0u8; hdr.size as usize];
            if !payload.is_empty()
                && read_exact_with_fds(&stream, &mut payload, &mut fds)
                    .await
                    .is_err()
            {
                break;
            }
            if let Some((reply_hdr, reply_body)) = session.handle_message(hdr, &payload, fds).await
            {
                if stream.write_all(&reply_hdr.to_le_bytes()).await.is_err() {
                    break;
                }
                if !reply_body.is_empty() && stream.write_all(&reply_body).await.is_err() {
                    break;
                }
            }
        }
        session.reset_async().await;
    }

    pub async fn serve_vhost_user_until(
        vfs: Arc<Vfs>,
        opts: VirtioFsOptions,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), String> {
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
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (stream, _) = accepted.map_err(|e| format!("vhost-user accept error: {e}"))?;
                    let vfs_c = vfs.clone();
                    tokio::spawn(async move {
                        serve_connection(stream, vfs_c).await;
                    });
                }
            }
        }
        vfs.clear_handles();
        let _ = std::fs::remove_file(&opts.socket_path);
        Ok(())
    }

    pub async fn serve_vhost_user(vfs: Arc<Vfs>, opts: VirtioFsOptions) -> Result<(), String> {
        let (tx, rx) = watch::channel(false);
        let mut sigterm = signal(SignalKind::terminate())
            .map_err(|e| format!("Failed installing SIGTERM handler: {e}"))?;
        let sig_task = tokio::spawn(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            let _ = tx.send(true);
        });
        let res = serve_vhost_user_until(vfs, opts, rx).await;
        sig_task.abort();
        res
    }
}

#[cfg(target_os = "linux")]
pub async fn serve_vhost_user(vfs: Arc<Vfs>, opts: VirtioFsOptions) -> Result<(), String> {
    linux_vhost::serve_vhost_user(vfs, opts).await
}

/// Starts the Linux vhost-user daemon until `shutdown_rx` becomes `true` (used by tests & embedded supervisors).
#[cfg(target_os = "linux")]
pub async fn serve_vhost_user_until(
    vfs: Arc<Vfs>,
    opts: VirtioFsOptions,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    linux_vhost::serve_vhost_user_until(vfs, opts, shutdown_rx).await
}

#[cfg(not(target_os = "linux"))]
pub async fn serve_vhost_user(_vfs: Arc<Vfs>, opts: VirtioFsOptions) -> Result<(), String> {
    Err(format!(
        "vhost-user virtio-fs daemon ('{}') is only supported on Linux. On Windows/macOS, use `omni fs serve-webdav` or `omni fs` CLI instead.",
        opts.socket_path.display()
    ))
}
