//! Portable Linux FUSE 7.31 binary wire codec and async dispatcher.
//!
//! Pure safe Rust — compiles and unit-tests on Linux, macOS, and Windows, and is shared by
//! both `omni-fusefs` (`/dev/fuse`) and `omni-virtiofs` (`vhost-user` split-virtqueue).

#![forbid(unsafe_code)]

use crate::{
    InvocationTable, IoctlChunk, IoctlExecResult, IOCTL_CHUNK_DATA_LEN, IOCTL_CHUNK_SIZE,
    IOCTL_CMD_EXEC, IOCTL_CMD_READ_OUTPUT, IOCTL_CMD_WRITE_INPUT, IOCTL_EXEC_RESULT_SIZE,
};
use omni_vfs::{Attr, FileKind, FsError, Vfs};
use std::ffi::OsStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

// FUSE 7.31 protocol version constants.
pub const FUSE_KERNEL_VERSION: u32 = 7;
pub const FUSE_KERNEL_MINOR_VERSION: u32 = 31;

// Wire struct byte lengths (Linux `<linux/fuse.h>` ABI 7.31).
pub const FUSE_IN_HEADER_LEN: usize = 40;
pub const FUSE_OUT_HEADER_LEN: usize = 16;
pub const FUSE_ATTR_LEN: usize = 88;
pub const FUSE_ENTRY_OUT_LEN: usize = 128;
pub const FUSE_ATTR_OUT_LEN: usize = 104;
pub const FUSE_OPEN_OUT_LEN: usize = 16;
pub const FUSE_INIT_IN_LEN: usize = 16;
pub const FUSE_INIT_OUT_LEN: usize = 64;
pub const FUSE_STATFS_OUT_LEN: usize = 80;
pub const FUSE_IOCTL_IN_LEN: usize = 32;
pub const FUSE_IOCTL_OUT_LEN: usize = 16;
pub const FUSE_DIRENT_HEADER_LEN: usize = 24;

// FUSE opcodes (`enum fuse_opcode`).
pub const FUSE_LOOKUP: u32 = 1;
pub const FUSE_FORGET: u32 = 2;
pub const FUSE_GETATTR: u32 = 3;
pub const FUSE_SETATTR: u32 = 4;
pub const FUSE_SYMLINK: u32 = 6;
pub const FUSE_MKNOD: u32 = 8;
pub const FUSE_MKDIR: u32 = 9;
pub const FUSE_UNLINK: u32 = 10;
pub const FUSE_RMDIR: u32 = 11;
pub const FUSE_RENAME: u32 = 12;
pub const FUSE_LINK: u32 = 13;
pub const FUSE_OPEN: u32 = 14;
pub const FUSE_READ: u32 = 15;
pub const FUSE_WRITE: u32 = 16;
pub const FUSE_STATFS: u32 = 17;
pub const FUSE_RELEASE: u32 = 18;
pub const FUSE_FSYNC: u32 = 20;
pub const FUSE_SETXATTR: u32 = 21;
pub const FUSE_GETXATTR: u32 = 22;
pub const FUSE_LISTXATTR: u32 = 23;
pub const FUSE_REMOVEXATTR: u32 = 24;
pub const FUSE_FLUSH: u32 = 25;
pub const FUSE_INIT: u32 = 26;
pub const FUSE_OPENDIR: u32 = 27;
pub const FUSE_READDIR: u32 = 28;
pub const FUSE_RELEASEDIR: u32 = 29;
pub const FUSE_FSYNCDIR: u32 = 30;
pub const FUSE_ACCESS: u32 = 34;
pub const FUSE_CREATE: u32 = 35;
pub const FUSE_DESTROY: u32 = 38;
pub const FUSE_IOCTL: u32 = 39;
pub const FUSE_BATCH_FORGET: u32 = 42;
pub const FUSE_FALLOCATE: u32 = 43;
pub const FUSE_READDIRPLUS: u32 = 44;
pub const FUSE_RENAME2: u32 = 45;

// FUSE INIT feature flags.
pub const FUSE_ASYNC_READ: u32 = 1 << 0;
pub const FUSE_AUTO_INVAL_DATA: u32 = 1 << 12;
pub const FUSE_DO_READDIRPLUS: u32 = 1 << 13;
pub const FUSE_MAX_PAGES: u32 = 1 << 22;

// FUSE OPEN flags.
pub const FOPEN_DIRECT_IO: u32 = 1 << 0;
pub const FOPEN_KEEP_CACHE: u32 = 1 << 1;

// FUSE GETATTR flags.
pub const FUSE_GETATTR_FH: u32 = 1 << 0;

// POSIX dirent d_type values.
pub const DT_DIR: u32 = 4;
pub const DT_REG: u32 = 8;

// Standard Linux asm-generic errno constants.
pub const ENOENT: i32 = 2;
pub const EIO: i32 = 5;
pub const EBADF: i32 = 9;
pub const ENOMEM: i32 = 12;
pub const ENOTDIR: i32 = 20;
pub const EISDIR: i32 = 21;
pub const EINVAL: i32 = 22;
pub const EMFILE: i32 = 24;
pub const ENOTTY: i32 = 25;
pub const EROFS: i32 = 30;
pub const ERANGE: i32 = 34;
pub const ENOSYS: i32 = 38;
pub const ENODATA: i32 = 61;

// POSIX open access mode bits (`O_ACCMODE = 0x3`, `O_RDONLY = 0`, `O_TRUNC = 0o1000`).
const O_ACCMODE: u32 = 0x3;
const O_TRUNC: u32 = 0o1000;

/// Decoded 40-byte `fuse_in_header`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FuseInHeader {
    pub len: u32,
    pub opcode: u32,
    pub unique: u64,
    pub nodeid: u64,
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    pub padding: u32,
}

impl FuseInHeader {
    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < FUSE_IN_HEADER_LEN {
            return None;
        }
        Some(Self {
            len: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            opcode: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            unique: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            nodeid: u64::from_le_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
            uid: u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]),
            gid: u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]),
            pid: u32::from_le_bytes([buf[32], buf[33], buf[34], buf[35]]),
            padding: u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]),
        })
    }

    pub fn to_le_bytes(&self) -> [u8; FUSE_IN_HEADER_LEN] {
        let mut out = [0u8; FUSE_IN_HEADER_LEN];
        out[0..4].copy_from_slice(&self.len.to_le_bytes());
        out[4..8].copy_from_slice(&self.opcode.to_le_bytes());
        out[8..16].copy_from_slice(&self.unique.to_le_bytes());
        out[16..24].copy_from_slice(&self.nodeid.to_le_bytes());
        out[24..28].copy_from_slice(&self.uid.to_le_bytes());
        out[28..32].copy_from_slice(&self.gid.to_le_bytes());
        out[32..36].copy_from_slice(&self.pid.to_le_bytes());
        out[36..40].copy_from_slice(&self.padding.to_le_bytes());
        out
    }
}

/// Decoded 16-byte `fuse_out_header`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FuseOutHeader {
    pub len: u32,
    pub error: i32,
    pub unique: u64,
}

impl FuseOutHeader {
    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < FUSE_OUT_HEADER_LEN {
            return None;
        }
        Some(Self {
            len: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            error: i32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            unique: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
        })
    }

    pub fn to_le_bytes(&self) -> [u8; FUSE_OUT_HEADER_LEN] {
        let mut out = [0u8; FUSE_OUT_HEADER_LEN];
        out[0..4].copy_from_slice(&self.len.to_le_bytes());
        out[4..8].copy_from_slice(&self.error.to_le_bytes());
        out[8..16].copy_from_slice(&self.unique.to_le_bytes());
        out
    }
}

/// Helper to build a complete FUSE request frame (40-byte header + payload).
pub fn encode_fuse_request(opcode: u32, unique: u64, nodeid: u64, payload: &[u8]) -> Vec<u8> {
    let total_len = (FUSE_IN_HEADER_LEN + payload.len()) as u32;
    let hdr = FuseInHeader {
        len: total_len,
        opcode,
        unique,
        nodeid,
        uid: 0,
        gid: 0,
        pid: 0,
        padding: 0,
    };
    let mut frame = Vec::with_capacity(total_len as usize);
    frame.extend_from_slice(&hdr.to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Maps `omni_vfs::FsError` to positive POSIX errno values.
pub fn fs_error_to_errno(err: FsError) -> i32 {
    match err {
        FsError::NotFound => ENOENT,
        FsError::Io => EIO,
        FsError::BadHandle => EBADF,
        FsError::NotDirectory => ENOTDIR,
        FsError::IsDirectory => EISDIR,
        FsError::TooManyOpenFiles => EMFILE,
        FsError::NotTool => ENOTTY,
        FsError::SnapshotBudget => ENOMEM,
        FsError::NoAttribute => ENODATA,
    }
}

fn encode_ok_reply(unique: u64, payload: &[u8]) -> Vec<u8> {
    let len = (FUSE_OUT_HEADER_LEN + payload.len()) as u32;
    let hdr = FuseOutHeader {
        len,
        error: 0,
        unique,
    };
    let mut out = Vec::with_capacity(len as usize);
    out.extend_from_slice(&hdr.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn encode_err_reply(unique: u64, positive_errno: i32) -> Vec<u8> {
    let hdr = FuseOutHeader {
        len: FUSE_OUT_HEADER_LEN as u32,
        error: -positive_errno.abs(),
        unique,
    };
    hdr.to_le_bytes().to_vec()
}

fn system_time_parts(t: SystemTime) -> (u64, u32) {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs(), d.subsec_nanos()),
        Err(_) => (0, 0),
    }
}

fn fuse_mode_bits(attr: &Attr) -> u32 {
    let kind_bits: u32 = match attr.kind {
        FileKind::Directory => 0o040_000,
        FileKind::File => 0o100_000,
    };
    kind_bits | u32::from(attr.perm)
}

fn push_fuse_attr(out: &mut Vec<u8>, attr: &Attr) {
    let (atime, atimensec) = system_time_parts(attr.timestamp);
    let (mtime, mtimensec) = system_time_parts(attr.modified);
    let blocks = attr.size.div_ceil(512);
    out.extend_from_slice(&attr.ino.to_le_bytes()); // 0..8   ino
    out.extend_from_slice(&attr.size.to_le_bytes()); // 8..16  size
    out.extend_from_slice(&blocks.to_le_bytes()); // 16..24 blocks
    out.extend_from_slice(&atime.to_le_bytes()); // 24..32 atime
    out.extend_from_slice(&mtime.to_le_bytes()); // 32..40 mtime
    out.extend_from_slice(&mtime.to_le_bytes()); // 40..48 ctime
    out.extend_from_slice(&atimensec.to_le_bytes()); // 48..52 atimensec
    out.extend_from_slice(&mtimensec.to_le_bytes()); // 52..56 mtimensec
    out.extend_from_slice(&mtimensec.to_le_bytes()); // 56..60 ctimensec
    out.extend_from_slice(&fuse_mode_bits(attr).to_le_bytes()); // 60..64 mode
    out.extend_from_slice(&attr.nlink.to_le_bytes()); // 64..68 nlink
    out.extend_from_slice(&0u32.to_le_bytes()); // 68..72 uid
    out.extend_from_slice(&0u32.to_le_bytes()); // 72..76 gid
    out.extend_from_slice(&0u32.to_le_bytes()); // 76..80 rdev
    out.extend_from_slice(&4096u32.to_le_bytes()); // 80..84 blksize
    out.extend_from_slice(&0u32.to_le_bytes()); // 84..88 flags
}

fn push_fuse_entry_out(out: &mut Vec<u8>, nodeid: u64, generation: u64, attr: &Attr) {
    out.extend_from_slice(&nodeid.to_le_bytes()); // 0..8   nodeid
    out.extend_from_slice(&generation.to_le_bytes()); // 8..16  generation
    out.extend_from_slice(&1u64.to_le_bytes()); // 16..24 entry_valid (1s)
    out.extend_from_slice(&1u64.to_le_bytes()); // 24..32 attr_valid (1s)
    out.extend_from_slice(&0u32.to_le_bytes()); // 32..36 entry_valid_nsec
    out.extend_from_slice(&0u32.to_le_bytes()); // 36..40 attr_valid_nsec
    push_fuse_attr(out, attr); // 40..128 attr (88 bytes)
}

fn parse_cstr_name(bytes: &[u8]) -> Option<&str> {
    let nul = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..nul]).ok()
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn dirent_type(kind: FileKind) -> u32 {
    match kind {
        FileKind::Directory => DT_DIR,
        FileKind::File => DT_REG,
    }
}

/// Dispatches a single raw FUSE 7.31 request frame against [`Vfs`] and [`InvocationTable`].
///
/// Returns `Some(reply_frame)` for all opcodes that expect a response, or `None` for
/// fire-and-forget opcodes (`FUSE_FORGET`, `FUSE_BATCH_FORGET`) and frames shorter than
/// the 40-byte `fuse_in_header`.
pub async fn dispatch_fuse_frame(
    vfs: &Arc<Vfs>,
    invocations: &InvocationTable,
    frame: &[u8],
) -> Option<Vec<u8>> {
    let hdr = FuseInHeader::from_le_bytes(frame)?;
    if matches!(hdr.opcode, FUSE_FORGET | FUSE_BATCH_FORGET) {
        return None;
    }
    let declared_len = hdr.len as usize;
    if declared_len < FUSE_IN_HEADER_LEN || declared_len > frame.len() {
        return Some(encode_err_reply(hdr.unique, EINVAL));
    }
    let body = &frame[FUSE_IN_HEADER_LEN..declared_len];

    match hdr.opcode {
        FUSE_INIT => {
            let Some(major) = read_u32_le(body, 0) else {
                return Some(encode_err_reply(hdr.unique, EINVAL));
            };
            let Some(minor) = read_u32_le(body, 4) else {
                return Some(encode_err_reply(hdr.unique, EINVAL));
            };
            let Some(max_readahead) = read_u32_le(body, 8) else {
                return Some(encode_err_reply(hdr.unique, EINVAL));
            };
            let Some(in_flags) = read_u32_le(body, 12) else {
                return Some(encode_err_reply(hdr.unique, EINVAL));
            };
            if major < FUSE_KERNEL_VERSION {
                return Some(encode_err_reply(hdr.unique, EIO));
            }
            let supported_flags =
                FUSE_ASYNC_READ | FUSE_DO_READDIRPLUS | FUSE_AUTO_INVAL_DATA | FUSE_MAX_PAGES;
            let negotiated_flags = in_flags & supported_flags;
            let mut out = Vec::with_capacity(FUSE_INIT_OUT_LEN);
            out.extend_from_slice(&FUSE_KERNEL_VERSION.to_le_bytes()); // 0..4   major
            out.extend_from_slice(&minor.min(FUSE_KERNEL_MINOR_VERSION).to_le_bytes()); // 4..8   minor
            out.extend_from_slice(&max_readahead.min(128 * 1024).to_le_bytes()); // 8..12  max_readahead
            out.extend_from_slice(&negotiated_flags.to_le_bytes()); // 12..16 flags
            out.extend_from_slice(&16u16.to_le_bytes()); // 16..18 max_background
            out.extend_from_slice(&12u16.to_le_bytes()); // 18..20 congestion_threshold
            out.extend_from_slice(&65536u32.to_le_bytes()); // 20..24 max_write
            out.extend_from_slice(&1u32.to_le_bytes()); // 24..28 time_gran (1ns)
            out.extend_from_slice(&32u16.to_le_bytes()); // 28..30 max_pages (128 KiB)
            out.extend_from_slice(&0u16.to_le_bytes()); // 30..32 map_alignment
            out.extend_from_slice(&[0u8; 32]); // 32..64 unused[8]
            Some(encode_ok_reply(hdr.unique, &out))
        }

        FUSE_LOOKUP => {
            let Some(name) = parse_cstr_name(body) else {
                return Some(encode_err_reply(hdr.unique, EINVAL));
            };
            if name.is_empty() {
                return Some(encode_err_reply(hdr.unique, ENOENT));
            }
            match vfs.lookup(hdr.nodeid, OsStr::new(name)) {
                Ok(attr) => {
                    let mut out = Vec::with_capacity(FUSE_ENTRY_OUT_LEN);
                    push_fuse_entry_out(&mut out, attr.ino, vfs.generation(), &attr);
                    Some(encode_ok_reply(hdr.unique, &out))
                }
                Err(e) => Some(encode_err_reply(hdr.unique, fs_error_to_errno(e))),
            }
        }

        FUSE_FORGET | FUSE_BATCH_FORGET => None,

        FUSE_GETATTR => {
            let getattr_flags = read_u32_le(body, 0).unwrap_or(0);
            let fh = if (getattr_flags & FUSE_GETATTR_FH) != 0 {
                read_u64_le(body, 8)
            } else {
                None
            };
            match vfs.attr(hdr.nodeid, fh) {
                Ok(attr) => {
                    let mut out = Vec::with_capacity(FUSE_ATTR_OUT_LEN);
                    out.extend_from_slice(&1u64.to_le_bytes()); // 0..8   attr_valid
                    out.extend_from_slice(&0u32.to_le_bytes()); // 8..12  attr_valid_nsec
                    out.extend_from_slice(&0u32.to_le_bytes()); // 12..16 dummy
                    push_fuse_attr(&mut out, &attr); // 16..104 attr
                    Some(encode_ok_reply(hdr.unique, &out))
                }
                Err(e) => Some(encode_err_reply(hdr.unique, fs_error_to_errno(e))),
            }
        }

        FUSE_OPEN => {
            let Some(flags) = read_u32_le(body, 0) else {
                return Some(encode_err_reply(hdr.unique, EINVAL));
            };
            if (flags & (O_ACCMODE | O_TRUNC)) != 0 {
                return Some(encode_err_reply(hdr.unique, EROFS));
            }
            match vfs.open(hdr.nodeid).await {
                Ok(opened) => {
                    let open_flags = if opened.immutable {
                        FOPEN_KEEP_CACHE
                    } else {
                        FOPEN_DIRECT_IO
                    };
                    let mut out = Vec::with_capacity(FUSE_OPEN_OUT_LEN);
                    out.extend_from_slice(&opened.fh.to_le_bytes());
                    out.extend_from_slice(&open_flags.to_le_bytes());
                    out.extend_from_slice(&0u32.to_le_bytes());
                    Some(encode_ok_reply(hdr.unique, &out))
                }
                Err(e) => Some(encode_err_reply(hdr.unique, fs_error_to_errno(e))),
            }
        }

        FUSE_READ => {
            let (Some(fh), Some(offset), Some(size)) = (
                read_u64_le(body, 0),
                read_u64_le(body, 8),
                read_u32_le(body, 16),
            ) else {
                return Some(encode_err_reply(hdr.unique, EINVAL));
            };
            let capped_size = size.min(1024 * 1024);
            match vfs.read(hdr.nodeid, fh, offset, capped_size) {
                Ok(bytes) => Some(encode_ok_reply(hdr.unique, bytes.as_ref())),
                Err(e) => Some(encode_err_reply(hdr.unique, fs_error_to_errno(e))),
            }
        }

        FUSE_STATFS => {
            let nodes = vfs.node_count() as u64;
            let mut out = Vec::with_capacity(FUSE_STATFS_OUT_LEN);
            out.extend_from_slice(&nodes.to_le_bytes()); // 0..8   blocks
            out.extend_from_slice(&0u64.to_le_bytes()); // 8..16  bfree
            out.extend_from_slice(&0u64.to_le_bytes()); // 16..24 bavail
            out.extend_from_slice(&nodes.to_le_bytes()); // 24..32 files
            out.extend_from_slice(&0u64.to_le_bytes()); // 32..40 ffree
            out.extend_from_slice(&4096u32.to_le_bytes()); // 40..44 bsize
            out.extend_from_slice(&255u32.to_le_bytes()); // 44..48 namelen
            out.extend_from_slice(&4096u32.to_le_bytes()); // 48..52 frsize
            out.extend_from_slice(&0u32.to_le_bytes()); // 52..56 padding
            out.extend_from_slice(&[0u8; 24]); // 56..80 spare[6]
            Some(encode_ok_reply(hdr.unique, &out))
        }

        FUSE_RELEASE => {
            let Some(fh) = read_u64_le(body, 0) else {
                return Some(encode_err_reply(hdr.unique, EINVAL));
            };
            vfs.release(hdr.nodeid, fh);
            invocations.release(hdr.nodeid, fh);
            Some(encode_ok_reply(hdr.unique, &[]))
        }

        FUSE_GETXATTR => {
            let Some(out_size) = read_u32_le(body, 0) else {
                return Some(encode_err_reply(hdr.unique, EINVAL));
            };
            let Some(name_slice) = body.get(8..) else {
                return Some(encode_err_reply(hdr.unique, EINVAL));
            };
            let Some(name) = parse_cstr_name(name_slice) else {
                return Some(encode_err_reply(hdr.unique, EINVAL));
            };
            match vfs.getxattr(hdr.nodeid, OsStr::new(name)) {
                Ok(val) => {
                    let bytes = val.as_ref();
                    if out_size == 0 {
                        let mut out = [0u8; 8];
                        out[0..4].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
                        Some(encode_ok_reply(hdr.unique, &out))
                    } else if (out_size as usize) < bytes.len() {
                        Some(encode_err_reply(hdr.unique, ERANGE))
                    } else {
                        Some(encode_ok_reply(hdr.unique, bytes))
                    }
                }
                Err(e) => Some(encode_err_reply(hdr.unique, fs_error_to_errno(e))),
            }
        }

        FUSE_LISTXATTR => {
            let Some(out_size) = read_u32_le(body, 0) else {
                return Some(encode_err_reply(hdr.unique, EINVAL));
            };
            match vfs.listxattr(hdr.nodeid) {
                Ok(names) => {
                    let mut buf = Vec::new();
                    for name in names {
                        buf.extend_from_slice(name.as_bytes());
                        buf.push(0);
                    }
                    if out_size == 0 {
                        let mut out = [0u8; 8];
                        out[0..4].copy_from_slice(&(buf.len() as u32).to_le_bytes());
                        Some(encode_ok_reply(hdr.unique, &out))
                    } else if (out_size as usize) < buf.len() {
                        Some(encode_err_reply(hdr.unique, ERANGE))
                    } else {
                        Some(encode_ok_reply(hdr.unique, &buf))
                    }
                }
                Err(e) => Some(encode_err_reply(hdr.unique, fs_error_to_errno(e))),
            }
        }

        FUSE_OPENDIR => match vfs.attr(hdr.nodeid, None) {
            Ok(attr) if attr.kind == FileKind::Directory => {
                let mut out = Vec::with_capacity(FUSE_OPEN_OUT_LEN);
                out.extend_from_slice(&0u64.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                Some(encode_ok_reply(hdr.unique, &out))
            }
            Ok(_) => Some(encode_err_reply(hdr.unique, ENOTDIR)),
            Err(e) => Some(encode_err_reply(hdr.unique, fs_error_to_errno(e))),
        },

        FUSE_READDIR => {
            let (Some(offset), Some(size)) = (read_u64_le(body, 8), read_u32_le(body, 16)) else {
                return Some(encode_err_reply(hdr.unique, EINVAL));
            };
            let max_bytes = (size as usize).min(1024 * 1024);
            let Ok(offset_usize) = usize::try_from(offset) else {
                return Some(encode_ok_reply(hdr.unique, &[]));
            };
            match vfs.readdir(hdr.nodeid, offset_usize) {
                Ok(entries) => {
                    let mut out = Vec::new();
                    for entry in entries {
                        let name_bytes = entry.name.as_bytes();
                        let raw_len = FUSE_DIRENT_HEADER_LEN + name_bytes.len();
                        let padded_len = (raw_len + 7) & !7;
                        if out.len().saturating_add(padded_len) > max_bytes {
                            break;
                        }
                        out.extend_from_slice(&entry.ino.to_le_bytes());
                        out.extend_from_slice(&(entry.next_offset as u64).to_le_bytes());
                        out.extend_from_slice(&(name_bytes.len() as u32).to_le_bytes());
                        out.extend_from_slice(&dirent_type(entry.kind).to_le_bytes());
                        out.extend_from_slice(name_bytes);
                        let pad = padded_len - raw_len;
                        if pad > 0 {
                            out.resize(out.len() + pad, 0);
                        }
                    }
                    Some(encode_ok_reply(hdr.unique, &out))
                }
                Err(e) => Some(encode_err_reply(hdr.unique, fs_error_to_errno(e))),
            }
        }

        FUSE_READDIRPLUS => {
            let (Some(offset), Some(size)) = (read_u64_le(body, 8), read_u32_le(body, 16)) else {
                return Some(encode_err_reply(hdr.unique, EINVAL));
            };
            let max_bytes = (size as usize).min(1024 * 1024);
            let Ok(offset_usize) = usize::try_from(offset) else {
                return Some(encode_ok_reply(hdr.unique, &[]));
            };
            let gen = vfs.generation();
            match vfs.readdir(hdr.nodeid, offset_usize) {
                Ok(entries) => {
                    let mut out = Vec::new();
                    for entry in entries {
                        let Ok(attr) = vfs.attr(entry.ino, None) else {
                            continue;
                        };
                        let name_bytes = entry.name.as_bytes();
                        let raw_len =
                            FUSE_ENTRY_OUT_LEN + FUSE_DIRENT_HEADER_LEN + name_bytes.len();
                        let padded_len = (raw_len + 7) & !7;
                        if out.len().saturating_add(padded_len) > max_bytes {
                            break;
                        }
                        // Per Linux FUSE READDIRPLUS spec, `.` and `..` report nodeid=0 in
                        // entry_out so the kernel does not bump lookup refcounts for them.
                        let entry_nodeid = if entry.name == "." || entry.name == ".." {
                            0
                        } else {
                            entry.ino
                        };
                        push_fuse_entry_out(&mut out, entry_nodeid, gen, &attr);
                        out.extend_from_slice(&entry.ino.to_le_bytes());
                        out.extend_from_slice(&(entry.next_offset as u64).to_le_bytes());
                        out.extend_from_slice(&(name_bytes.len() as u32).to_le_bytes());
                        out.extend_from_slice(&dirent_type(entry.kind).to_le_bytes());
                        out.extend_from_slice(name_bytes);
                        let pad = padded_len - raw_len;
                        if pad > 0 {
                            out.resize(out.len() + pad, 0);
                        }
                    }
                    Some(encode_ok_reply(hdr.unique, &out))
                }
                Err(e) => Some(encode_err_reply(hdr.unique, fs_error_to_errno(e))),
            }
        }

        FUSE_RELEASEDIR | FUSE_FLUSH | FUSE_FSYNC | FUSE_FSYNCDIR => {
            Some(encode_ok_reply(hdr.unique, &[]))
        }

        FUSE_DESTROY => {
            vfs.clear_handles();
            invocations.clear();
            Some(encode_ok_reply(hdr.unique, &[]))
        }

        FUSE_IOCTL => Some(dispatch_ioctl(vfs, invocations, hdr, body).await),

        // All mutating opcodes strictly return `-EROFS` (read-only filesystem).
        FUSE_WRITE | FUSE_CREATE | FUSE_MKDIR | FUSE_UNLINK | FUSE_RMDIR | FUSE_RENAME
        | FUSE_RENAME2 | FUSE_SETATTR | FUSE_SETXATTR | FUSE_REMOVEXATTR | FUSE_SYMLINK
        | FUSE_LINK | FUSE_MKNOD | FUSE_FALLOCATE => Some(encode_err_reply(hdr.unique, EROFS)),

        FUSE_ACCESS => Some(encode_err_reply(hdr.unique, ENOSYS)),

        _ => Some(encode_err_reply(hdr.unique, ENOSYS)),
    }
}

async fn dispatch_ioctl(
    vfs: &Arc<Vfs>,
    invocations: &InvocationTable,
    hdr: FuseInHeader,
    body: &[u8],
) -> Vec<u8> {
    if body.len() < FUSE_IOCTL_IN_LEN {
        return encode_err_reply(hdr.unique, EINVAL);
    }
    let fh = read_u64_le(body, 0).unwrap_or(0);
    let _flags = read_u32_le(body, 8).unwrap_or(0);
    let cmd = read_u32_le(body, 12).unwrap_or(0);
    let _arg = read_u64_le(body, 16).unwrap_or(0);
    let in_size = read_u32_le(body, 24).unwrap_or(0) as usize;
    let out_size = read_u32_le(body, 28).unwrap_or(0) as usize;

    let Some(in_data) = body.get(FUSE_IOCTL_IN_LEN..FUSE_IOCTL_IN_LEN.saturating_add(in_size))
    else {
        return encode_err_reply(hdr.unique, EINVAL);
    };

    if let Err(e) = vfs.validate_tool(hdr.nodeid, fh) {
        return encode_err_reply(hdr.unique, fs_error_to_errno(e));
    }

    match cmd {
        IOCTL_CMD_WRITE_INPUT => {
            let Some(chunk) = IoctlChunk::from_le_bytes(in_data) else {
                return encode_err_reply(hdr.unique, EINVAL);
            };
            let len = chunk.len as usize;
            if len > IOCTL_CHUNK_DATA_LEN {
                return encode_err_reply(hdr.unique, EINVAL);
            }
            if let Err(e) = invocations.append_input_at(
                hdr.nodeid,
                fh,
                chunk.offset as usize,
                &chunk.data[..len],
            ) {
                return encode_err_reply(hdr.unique, fs_error_to_errno(e));
            }
            let ioctl_out = [0u8; FUSE_IOCTL_OUT_LEN];
            encode_ok_reply(hdr.unique, &ioctl_out)
        }

        IOCTL_CMD_EXEC => {
            if out_size < IOCTL_EXEC_RESULT_SIZE {
                return encode_err_reply(hdr.unique, EINVAL);
            }
            match invocations.execute(vfs, hdr.nodeid, fh, None).await {
                Ok(tool_out) => {
                    let exec_res = IoctlExecResult {
                        status: IoctlExecResult::status_code_from(tool_out.status),
                        total_len: tool_out.bytes.len().min(u32::MAX as usize) as u32,
                    };
                    let mut out = Vec::with_capacity(FUSE_IOCTL_OUT_LEN + IOCTL_EXEC_RESULT_SIZE);
                    out.extend_from_slice(&[0u8; FUSE_IOCTL_OUT_LEN]);
                    out.extend_from_slice(&exec_res.to_le_bytes());
                    encode_ok_reply(hdr.unique, &out)
                }
                Err(e) => encode_err_reply(hdr.unique, fs_error_to_errno(e)),
            }
        }

        IOCTL_CMD_READ_OUTPUT => {
            if in_data.len() < 8 || out_size < IOCTL_CHUNK_SIZE {
                return encode_err_reply(hdr.unique, EINVAL);
            }
            let req_len = read_u32_le(in_data, 0).unwrap_or(0) as usize;
            let offset = read_u32_le(in_data, 4).unwrap_or(0);
            let max_copy = req_len.min(IOCTL_CHUNK_DATA_LEN);
            let Some(slice) = invocations.read_output(hdr.nodeid, fh, offset as usize, max_copy)
            else {
                return encode_err_reply(hdr.unique, ENODATA);
            };
            let mut resp_chunk = IoctlChunk {
                len: slice.len() as u32,
                offset,
                data: [0u8; IOCTL_CHUNK_DATA_LEN],
            };
            resp_chunk.data[..slice.len()].copy_from_slice(&slice);
            let mut out = Vec::with_capacity(FUSE_IOCTL_OUT_LEN + IOCTL_CHUNK_SIZE);
            out.extend_from_slice(&[0u8; FUSE_IOCTL_OUT_LEN]);
            out.extend_from_slice(&resp_chunk.to_le_bytes());
            encode_ok_reply(hdr.unique, &out)
        }

        _ => encode_err_reply(hdr.unique, ENOTTY),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use omni_vfs::backend::{
        BoxFuture, CatalogSnapshot, ResourcePayload, ToolCallRequest, VfsBackend,
    };
    use omni_vfs::json;
    use omni_vfs::{ToolOutput, ToolStatus, ROOT};
    use std::path::Path;

    struct FuseTestBackend;

    impl VfsBackend for FuseTestBackend {
        fn server_name(&self) -> &str {
            "fuse-wire-test"
        }

        fn discover_catalog(&self) -> BoxFuture<'_, Result<CatalogSnapshot, String>> {
            Box::pin(async {
                Ok(CatalogSnapshot {
                    tools: vec![json!({
                        "name": "echo_big",
                        "description": "Echoes input back",
                        "inputSchema": { "type": "object", "properties": { "msg": { "type": "string" } } }
                    })],
                    resources: vec![json!({
                        "uri": "doc://hello.txt",
                        "name": "hello.txt",
                        "mimeType": "text/plain",
                        "size": 12
                    })],
                    skills: Vec::new(),
                })
            })
        }

        fn read_resource<'a>(
            &'a self,
            uri: &'a str,
        ) -> BoxFuture<'a, Result<ResourcePayload, String>> {
            let uri = uri.to_string();
            Box::pin(async move {
                if uri == "doc://hello.txt" {
                    Ok(ResourcePayload {
                        bytes: b"hello world!".to_vec(),
                        mime: Some("text/plain".to_string()),
                        ttl: None,
                    })
                } else {
                    Err(format!("missing: {uri}"))
                }
            })
        }

        fn call_tool(&self, req: ToolCallRequest) -> BoxFuture<'_, Result<ToolOutput, String>> {
            Box::pin(async move {
                let msg = req
                    .arguments
                    .get("msg")
                    .and_then(|v| v.as_str())
                    .unwrap_or("default");
                let body = json!({
                    "tool": req.name,
                    "echo": msg,
                    "len": msg.len() as i64
                });
                Ok(ToolOutput {
                    bytes: body.to_string_compact().into_bytes(),
                    status: ToolStatus::Json,
                })
            })
        }
    }

    #[test]
    fn restricted_ioctl_constants_match_linux_abi() {
        assert_eq!(IOCTL_CHUNK_SIZE, 4104);
        assert_eq!(IOCTL_CMD_WRITE_INPUT, 0x5008_4D01);
        assert_eq!(IOCTL_CMD_EXEC, 0xC008_4D02);
        assert_eq!(IOCTL_CMD_READ_OUTPUT, 0xD008_4D03);
    }

    #[tokio::test]
    async fn fuse_wire_handles_all_read_opcodes_ioctl_and_erofs() {
        let vfs = Vfs::mount(
            vec![Arc::new(FuseTestBackend)],
            Path::new("/usr/bin/omni-fs-helper"),
            None,
        )
        .await
        .expect("mount");
        let inv = InvocationTable::new();

        // 1. FUSE_INIT
        let mut init_in = Vec::new();
        init_in.extend_from_slice(&7u32.to_le_bytes());
        init_in.extend_from_slice(&38u32.to_le_bytes());
        init_in.extend_from_slice(&(256 * 1024u32).to_le_bytes());
        init_in.extend_from_slice(&(FUSE_ASYNC_READ | FUSE_DO_READDIRPLUS).to_le_bytes());
        let reply =
            dispatch_fuse_frame(&vfs, &inv, &encode_fuse_request(FUSE_INIT, 1, 0, &init_in))
                .await
                .expect("init reply");
        let out_hdr = FuseOutHeader::from_le_bytes(&reply).unwrap();
        assert_eq!(out_hdr.error, 0);
        assert_eq!(out_hdr.unique, 1);
        assert_eq!(reply.len(), FUSE_OUT_HEADER_LEN + FUSE_INIT_OUT_LEN);
        assert_eq!(read_u32_le(&reply, FUSE_OUT_HEADER_LEN), Some(7));
        assert_eq!(read_u32_le(&reply, FUSE_OUT_HEADER_LEN + 4), Some(31));

        // 2. FUSE_LOOKUP("resources") -> verify generation == 1
        let reply = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_LOOKUP, 2, ROOT, b"resources\0"),
        )
        .await
        .unwrap();
        let out_hdr = FuseOutHeader::from_le_bytes(&reply).unwrap();
        assert_eq!(out_hdr.error, 0);
        assert_eq!(reply.len(), FUSE_OUT_HEADER_LEN + FUSE_ENTRY_OUT_LEN);
        let res_ino = read_u64_le(&reply, FUSE_OUT_HEADER_LEN).unwrap();
        let gen = read_u64_le(&reply, FUSE_OUT_HEADER_LEN + 8).unwrap();
        assert_eq!(gen, 1);

        // Reload bumps generation -> FUSE_LOOKUP must report generation == 2
        assert_eq!(vfs.reload().await.unwrap(), 2);
        let reply2 = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_LOOKUP, 3, ROOT, b"resources\0"),
        )
        .await
        .unwrap();
        assert_eq!(read_u64_le(&reply2, FUSE_OUT_HEADER_LEN + 8), Some(2));

        // 3. FUSE_FORGET produces None (no reply)
        assert!(dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_FORGET, 4, res_ino, &1u64.to_le_bytes()),
        )
        .await
        .is_none());

        // 4. FUSE_GETATTR + FUSE_STATFS
        let getattr_reply = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_GETATTR, 5, ROOT, &[0u8; 16]),
        )
        .await
        .unwrap();
        assert_eq!(
            FuseOutHeader::from_le_bytes(&getattr_reply).unwrap().error,
            0
        );
        assert_eq!(getattr_reply.len(), FUSE_OUT_HEADER_LEN + FUSE_ATTR_OUT_LEN);

        let statfs_reply =
            dispatch_fuse_frame(&vfs, &inv, &encode_fuse_request(FUSE_STATFS, 6, ROOT, &[]))
                .await
                .unwrap();
        assert_eq!(
            FuseOutHeader::from_le_bytes(&statfs_reply).unwrap().error,
            0
        );
        assert_eq!(
            statfs_reply.len(),
            FUSE_OUT_HEADER_LEN + FUSE_STATFS_OUT_LEN
        );

        // 5. FUSE_OPENDIR + FUSE_READDIR + FUSE_READDIRPLUS + FUSE_RELEASEDIR
        let opendir_reply = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_OPENDIR, 7, ROOT, &[0u8; 8]),
        )
        .await
        .unwrap();
        assert_eq!(
            FuseOutHeader::from_le_bytes(&opendir_reply).unwrap().error,
            0
        );

        let mut read_dir_in = vec![0u8; 40];
        read_dir_in[16..20].copy_from_slice(&4096u32.to_le_bytes());
        let rd_reply = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_READDIR, 8, ROOT, &read_dir_in),
        )
        .await
        .unwrap();
        assert_eq!(FuseOutHeader::from_le_bytes(&rd_reply).unwrap().error, 0);
        assert!(rd_reply.len() > FUSE_OUT_HEADER_LEN);

        let rdp_reply = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_READDIRPLUS, 9, ROOT, &read_dir_in),
        )
        .await
        .unwrap();
        assert_eq!(FuseOutHeader::from_le_bytes(&rdp_reply).unwrap().error, 0);
        assert!(rdp_reply.len() > FUSE_OUT_HEADER_LEN + FUSE_ENTRY_OUT_LEN);

        let rdir_reply = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_RELEASEDIR, 10, ROOT, &[0u8; 24]),
        )
        .await
        .unwrap();
        assert_eq!(FuseOutHeader::from_le_bytes(&rdir_reply).unwrap().error, 0);

        // 6. OPEN + READ + GETXATTR + LISTXATTR + RELEASE on doc://hello.txt
        let file_ino = vfs.resolve_path("resources/doc/hello.txt").unwrap();
        let open_reply = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_OPEN, 11, file_ino, &[0u8; 8]),
        )
        .await
        .unwrap();
        assert_eq!(FuseOutHeader::from_le_bytes(&open_reply).unwrap().error, 0);
        let fh = read_u64_le(&open_reply, FUSE_OUT_HEADER_LEN).unwrap();

        let mut read_in = vec![0u8; 40];
        read_in[0..8].copy_from_slice(&fh.to_le_bytes());
        read_in[8..16].copy_from_slice(&0u64.to_le_bytes());
        read_in[16..20].copy_from_slice(&64u32.to_le_bytes());
        let read_reply = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_READ, 12, file_ino, &read_in),
        )
        .await
        .unwrap();
        assert_eq!(&read_reply[FUSE_OUT_HEADER_LEN..], b"hello world!");

        // GETXATTR size probe, ERANGE, and full fetch
        let mut gx_probe = Vec::new();
        gx_probe.extend_from_slice(&0u32.to_le_bytes());
        gx_probe.extend_from_slice(&0u32.to_le_bytes());
        gx_probe.extend_from_slice(b"user.mcp.uri\0");
        let gx_size_reply = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_GETXATTR, 13, file_ino, &gx_probe),
        )
        .await
        .unwrap();
        let uri_len = read_u32_le(&gx_size_reply, FUSE_OUT_HEADER_LEN).unwrap();
        assert_eq!(uri_len as usize, b"doc://hello.txt".len());

        let mut gx_small = gx_probe.clone();
        gx_small[0..4].copy_from_slice(&4u32.to_le_bytes());
        let gx_erange = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_GETXATTR, 14, file_ino, &gx_small),
        )
        .await
        .unwrap();
        assert_eq!(
            FuseOutHeader::from_le_bytes(&gx_erange).unwrap().error,
            -ERANGE
        );

        let mut gx_full = gx_probe;
        gx_full[0..4].copy_from_slice(&64u32.to_le_bytes());
        let gx_val = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_GETXATTR, 15, file_ino, &gx_full),
        )
        .await
        .unwrap();
        assert_eq!(&gx_val[FUSE_OUT_HEADER_LEN..], b"doc://hello.txt");

        let mut lx_in = [0u8; 8];
        lx_in[0..4].copy_from_slice(&256u32.to_le_bytes());
        let lx_reply = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_LISTXATTR, 16, file_ino, &lx_in),
        )
        .await
        .unwrap();
        let lx_str = String::from_utf8_lossy(&lx_reply[FUSE_OUT_HEADER_LEN..]);
        assert!(lx_str.contains("user.mcp.uri\0"));

        let rel_reply = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_RELEASE, 17, file_ino, &fh.to_le_bytes()),
        )
        .await
        .unwrap();
        assert_eq!(FuseOutHeader::from_le_bytes(&rel_reply).unwrap().error, 0);

        // 7. FUSE_IOCTL multi-chunk (>4 KiB) WRITE_INPUT -> EXEC -> READ_OUTPUT
        let tool_ino = vfs.resolve_path("tools/echo_big").unwrap();
        let open_tool = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_OPEN, 18, tool_ino, &[0u8; 8]),
        )
        .await
        .unwrap();
        let tool_fh = read_u64_le(&open_tool, FUSE_OUT_HEADER_LEN).unwrap();

        let big_msg = "A".repeat(5000);
        let payload = format!("{{\"msg\":\"{big_msg}\"}}").into_bytes();
        let mut off = 0usize;
        let mut seq = 19u64;
        for part in payload.chunks(IOCTL_CHUNK_DATA_LEN) {
            let mut chunk = IoctlChunk {
                len: part.len() as u32,
                offset: off as u32,
                data: [0u8; IOCTL_CHUNK_DATA_LEN],
            };
            chunk.data[..part.len()].copy_from_slice(part);
            let mut ioctl_in = Vec::with_capacity(FUSE_IOCTL_IN_LEN + IOCTL_CHUNK_SIZE);
            ioctl_in.extend_from_slice(&tool_fh.to_le_bytes());
            ioctl_in.extend_from_slice(&0u32.to_le_bytes());
            ioctl_in.extend_from_slice(&IOCTL_CMD_WRITE_INPUT.to_le_bytes());
            ioctl_in.extend_from_slice(&0u64.to_le_bytes());
            ioctl_in.extend_from_slice(&(IOCTL_CHUNK_SIZE as u32).to_le_bytes());
            ioctl_in.extend_from_slice(&0u32.to_le_bytes());
            ioctl_in.extend_from_slice(&chunk.to_le_bytes());
            let r = dispatch_fuse_frame(
                &vfs,
                &inv,
                &encode_fuse_request(FUSE_IOCTL, seq, tool_ino, &ioctl_in),
            )
            .await
            .unwrap();
            assert_eq!(FuseOutHeader::from_le_bytes(&r).unwrap().error, 0);
            off += part.len();
            seq += 1;
        }

        // EXEC
        let mut exec_in = Vec::with_capacity(FUSE_IOCTL_IN_LEN);
        exec_in.extend_from_slice(&tool_fh.to_le_bytes());
        exec_in.extend_from_slice(&0u32.to_le_bytes());
        exec_in.extend_from_slice(&IOCTL_CMD_EXEC.to_le_bytes());
        exec_in.extend_from_slice(&0u64.to_le_bytes());
        exec_in.extend_from_slice(&0u32.to_le_bytes());
        exec_in.extend_from_slice(&(IOCTL_EXEC_RESULT_SIZE as u32).to_le_bytes());
        let exec_reply = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_IOCTL, seq, tool_ino, &exec_in),
        )
        .await
        .unwrap();
        assert_eq!(FuseOutHeader::from_le_bytes(&exec_reply).unwrap().error, 0);
        let exec_res =
            IoctlExecResult::from_le_bytes(&exec_reply[FUSE_OUT_HEADER_LEN + FUSE_IOCTL_OUT_LEN..])
                .unwrap();
        assert_eq!(exec_res.tool_status(), ToolStatus::Json);
        assert!(exec_res.total_len > 5000);

        // READ_OUTPUT loop across 2 chunks
        let mut collected = Vec::new();
        let mut roff = 0u32;
        while collected.len() < exec_res.total_len as usize {
            seq += 1;
            let req_chunk = IoctlChunk {
                len: IOCTL_CHUNK_DATA_LEN as u32,
                offset: roff,
                data: [0u8; IOCTL_CHUNK_DATA_LEN],
            };
            let mut ro_in = Vec::with_capacity(FUSE_IOCTL_IN_LEN + IOCTL_CHUNK_SIZE);
            ro_in.extend_from_slice(&tool_fh.to_le_bytes());
            ro_in.extend_from_slice(&0u32.to_le_bytes());
            ro_in.extend_from_slice(&IOCTL_CMD_READ_OUTPUT.to_le_bytes());
            ro_in.extend_from_slice(&0u64.to_le_bytes());
            ro_in.extend_from_slice(&(IOCTL_CHUNK_SIZE as u32).to_le_bytes());
            ro_in.extend_from_slice(&(IOCTL_CHUNK_SIZE as u32).to_le_bytes());
            ro_in.extend_from_slice(&req_chunk.to_le_bytes());
            let ro_reply = dispatch_fuse_frame(
                &vfs,
                &inv,
                &encode_fuse_request(FUSE_IOCTL, seq, tool_ino, &ro_in),
            )
            .await
            .unwrap();
            assert_eq!(FuseOutHeader::from_le_bytes(&ro_reply).unwrap().error, 0);
            let out_chunk =
                IoctlChunk::from_le_bytes(&ro_reply[FUSE_OUT_HEADER_LEN + FUSE_IOCTL_OUT_LEN..])
                    .unwrap();
            assert!(out_chunk.len > 0);
            collected.extend_from_slice(&out_chunk.data[..out_chunk.len as usize]);
            roff += out_chunk.len;
        }
        let parsed = omni_vfs::json::JsonValue::parse_slice(&collected).unwrap();
        assert_eq!(parsed["len"].as_i64(), Some(5000));
        assert_eq!(parsed["tool"].as_str(), Some("echo_big"));

        // 8. All mutating opcodes return -EROFS
        for (idx, op) in [
            FUSE_WRITE,
            FUSE_CREATE,
            FUSE_MKDIR,
            FUSE_UNLINK,
            FUSE_RMDIR,
            FUSE_RENAME,
            FUSE_RENAME2,
            FUSE_SETATTR,
            FUSE_SETXATTR,
            FUSE_REMOVEXATTR,
            FUSE_SYMLINK,
            FUSE_LINK,
            FUSE_MKNOD,
            FUSE_FALLOCATE,
        ]
        .into_iter()
        .enumerate()
        {
            let r = dispatch_fuse_frame(
                &vfs,
                &inv,
                &encode_fuse_request(op, 100 + idx as u64, ROOT, &[]),
            )
            .await
            .unwrap();
            assert_eq!(
                FuseOutHeader::from_le_bytes(&r).unwrap().error,
                -EROFS,
                "mutating opcode {op} must return -EROFS"
            );
        }

        // 9. FUSE_DESTROY clears handles cleanly
        let destroy_r =
            dispatch_fuse_frame(&vfs, &inv, &encode_fuse_request(FUSE_DESTROY, 200, 0, &[]))
                .await
                .unwrap();
        assert_eq!(FuseOutHeader::from_le_bytes(&destroy_r).unwrap().error, 0);
    }

    #[tokio::test]
    async fn fuse_wire_adversarial_truncated_frames_pagination_and_ioctl_errors() {
        let vfs = Vfs::mount(
            vec![Arc::new(FuseTestBackend)],
            Path::new("/usr/bin/omni-fs-helper"),
            None,
        )
        .await
        .expect("mount");
        let inv = InvocationTable::new();

        // 1. Sub-header frame (< 40 bytes) returns None; truncated declared_len > frame.len() returns -EINVAL
        assert!(dispatch_fuse_frame(&vfs, &inv, &[0u8; 39]).await.is_none());

        let mut trunc_lookup = encode_fuse_request(FUSE_LOOKUP, 1, ROOT, b"resources\0");
        trunc_lookup.truncate(FUSE_IN_HEADER_LEN + 4); // hdr.len still claims 50, only 44 bytes present
        let r = dispatch_fuse_frame(&vfs, &inv, &trunc_lookup)
            .await
            .unwrap();
        assert_eq!(FuseOutHeader::from_le_bytes(&r).unwrap().error, -EINVAL);

        let mut bad_small_len = encode_fuse_request(FUSE_GETATTR, 2, ROOT, &[0u8; 16]);
        bad_small_len[0..4].copy_from_slice(&12u32.to_le_bytes());
        let r = dispatch_fuse_frame(&vfs, &inv, &bad_small_len)
            .await
            .unwrap();
        assert_eq!(FuseOutHeader::from_le_bytes(&r).unwrap().error, -EINVAL);

        // 2. FUSE_OPEN write modes (O_WRONLY=1, O_RDWR=2, O_TRUNC=0o1000) -> -EROFS; truncated -> -EINVAL
        let file_ino = vfs.resolve_path("resources/doc/hello.txt").unwrap();
        for (seq, flags) in [(10u64, 1u32), (11, 2), (12, O_TRUNC)] {
            let mut open_in = [0u8; 8];
            open_in[0..4].copy_from_slice(&flags.to_le_bytes());
            let r = dispatch_fuse_frame(
                &vfs,
                &inv,
                &encode_fuse_request(FUSE_OPEN, seq, file_ino, &open_in),
            )
            .await
            .unwrap();
            assert_eq!(FuseOutHeader::from_le_bytes(&r).unwrap().error, -EROFS);
        }
        let trunc_open = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_OPEN, 13, file_ino, &[0u8; 2]),
        )
        .await
        .unwrap();
        assert_eq!(
            FuseOutHeader::from_le_bytes(&trunc_open).unwrap().error,
            -EINVAL
        );

        // 3. FUSE_READDIR pagination with tiny 64-byte buffer collects every root entry
        let mut collected_names = Vec::new();
        let mut next_off: u64 = 0;
        for step in 0..32u64 {
            let mut rd_in = vec![0u8; 40];
            rd_in[8..16].copy_from_slice(&next_off.to_le_bytes());
            rd_in[16..20].copy_from_slice(&64u32.to_le_bytes());
            let r = dispatch_fuse_frame(
                &vfs,
                &inv,
                &encode_fuse_request(FUSE_READDIR, 20 + step, ROOT, &rd_in),
            )
            .await
            .unwrap();
            assert_eq!(FuseOutHeader::from_le_bytes(&r).unwrap().error, 0);
            let payload = &r[FUSE_OUT_HEADER_LEN..];
            if payload.is_empty() {
                break;
            }
            let mut pos = 0usize;
            while pos + FUSE_DIRENT_HEADER_LEN <= payload.len() {
                let off = read_u64_le(payload, pos + 8).unwrap();
                let namelen = read_u32_le(payload, pos + 16).unwrap() as usize;
                let name = std::str::from_utf8(
                    &payload[pos + FUSE_DIRENT_HEADER_LEN..pos + FUSE_DIRENT_HEADER_LEN + namelen],
                )
                .unwrap()
                .to_string();
                collected_names.push(name);
                next_off = off;
                let raw_len = FUSE_DIRENT_HEADER_LEN + namelen;
                pos += (raw_len + 7) & !7;
            }
        }
        assert!(collected_names.contains(&".".to_string()));
        assert!(collected_names.contains(&"..".to_string()));
        assert!(collected_names.contains(&"tools".to_string()));
        assert!(collected_names.contains(&"resources".to_string()));

        // 4. FUSE_IOCTL error paths: non-tool -> -ENOTTY, invalid fh -> -EBADF, non-contiguous offset -> -EIO, READ_OUTPUT before EXEC -> -ENODATA
        let open_file = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_OPEN, 60, file_ino, &[0u8; 8]),
        )
        .await
        .unwrap();
        let file_fh = read_u64_le(&open_file, FUSE_OUT_HEADER_LEN).unwrap();
        let mut non_tool_ioctl = Vec::with_capacity(FUSE_IOCTL_IN_LEN);
        non_tool_ioctl.extend_from_slice(&file_fh.to_le_bytes());
        non_tool_ioctl.extend_from_slice(&0u32.to_le_bytes());
        non_tool_ioctl.extend_from_slice(&IOCTL_CMD_EXEC.to_le_bytes());
        non_tool_ioctl.extend_from_slice(&0u64.to_le_bytes());
        non_tool_ioctl.extend_from_slice(&0u32.to_le_bytes());
        non_tool_ioctl.extend_from_slice(&(IOCTL_EXEC_RESULT_SIZE as u32).to_le_bytes());
        let r = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_IOCTL, 61, file_ino, &non_tool_ioctl),
        )
        .await
        .unwrap();
        assert_eq!(FuseOutHeader::from_le_bytes(&r).unwrap().error, -ENOTTY);

        let tool_ino = vfs.resolve_path("tools/echo_big").unwrap();
        let mut bad_fh_ioctl = non_tool_ioctl.clone();
        bad_fh_ioctl[0..8].copy_from_slice(&999_999u64.to_le_bytes());
        let r = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_IOCTL, 62, tool_ino, &bad_fh_ioctl),
        )
        .await
        .unwrap();
        assert_eq!(FuseOutHeader::from_le_bytes(&r).unwrap().error, -EBADF);

        let open_tool = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_OPEN, 63, tool_ino, &[0u8; 8]),
        )
        .await
        .unwrap();
        let tool_fh = read_u64_le(&open_tool, FUSE_OUT_HEADER_LEN).unwrap();

        // Non-contiguous WRITE_INPUT offset (offset = 10 when input len = 0) -> -EIO
        let bad_off_chunk = IoctlChunk {
            len: 2,
            offset: 10,
            data: [0u8; IOCTL_CHUNK_DATA_LEN],
        };
        let mut bad_off_in = Vec::with_capacity(FUSE_IOCTL_IN_LEN + IOCTL_CHUNK_SIZE);
        bad_off_in.extend_from_slice(&tool_fh.to_le_bytes());
        bad_off_in.extend_from_slice(&0u32.to_le_bytes());
        bad_off_in.extend_from_slice(&IOCTL_CMD_WRITE_INPUT.to_le_bytes());
        bad_off_in.extend_from_slice(&0u64.to_le_bytes());
        bad_off_in.extend_from_slice(&(IOCTL_CHUNK_SIZE as u32).to_le_bytes());
        bad_off_in.extend_from_slice(&0u32.to_le_bytes());
        bad_off_in.extend_from_slice(&bad_off_chunk.to_le_bytes());
        let r = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_IOCTL, 64, tool_ino, &bad_off_in),
        )
        .await
        .unwrap();
        assert_eq!(FuseOutHeader::from_le_bytes(&r).unwrap().error, -EIO);

        // READ_OUTPUT before EXEC -> -ENODATA
        let ro_chunk = IoctlChunk {
            len: 64,
            offset: 0,
            data: [0u8; IOCTL_CHUNK_DATA_LEN],
        };
        let mut ro_before_exec = Vec::with_capacity(FUSE_IOCTL_IN_LEN + IOCTL_CHUNK_SIZE);
        ro_before_exec.extend_from_slice(&tool_fh.to_le_bytes());
        ro_before_exec.extend_from_slice(&0u32.to_le_bytes());
        ro_before_exec.extend_from_slice(&IOCTL_CMD_READ_OUTPUT.to_le_bytes());
        ro_before_exec.extend_from_slice(&0u64.to_le_bytes());
        ro_before_exec.extend_from_slice(&(IOCTL_CHUNK_SIZE as u32).to_le_bytes());
        ro_before_exec.extend_from_slice(&(IOCTL_CHUNK_SIZE as u32).to_le_bytes());
        ro_before_exec.extend_from_slice(&ro_chunk.to_le_bytes());
        let r = dispatch_fuse_frame(
            &vfs,
            &inv,
            &encode_fuse_request(FUSE_IOCTL, 65, tool_ino, &ro_before_exec),
        )
        .await
        .unwrap();
        assert_eq!(FuseOutHeader::from_le_bytes(&r).unwrap().error, -ENODATA);
    }
}
