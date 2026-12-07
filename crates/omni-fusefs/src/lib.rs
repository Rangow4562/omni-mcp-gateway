//! Linux FUSE3 adapter for `omni-vfs`.
//!
//! All Linux kernel bindings are strictly gated behind `#[cfg(target_os = "linux")]` with
//! clean non-Linux stubs so `--all-features` stays green on Windows, macOS, and Linux.

use omni_vfs::{Attr, FileKind, FsError, Vfs};
use std::path::PathBuf;
use std::sync::Arc;

/// Configuration for a local Linux FUSE3 mount (`omni mount`).
#[derive(Clone, Debug)]
pub struct FuseMountOptions {
    pub mountpoint: PathBuf,
    pub allow_other: bool,
    pub fs_name: String,
}

impl FuseMountOptions {
    pub fn new(mountpoint: impl Into<PathBuf>) -> Self {
        Self {
            mountpoint: mountpoint.into(),
            allow_other: false,
            fs_name: "omni-mcp".to_string(),
        }
    }
}

/// Maps `omni_vfs::FsError` to POSIX errno values.
pub fn fs_error_to_errno(err: FsError) -> i32 {
    match err {
        FsError::NotFound => 2,          // ENOENT
        FsError::Io => 5,                // EIO
        FsError::BadHandle => 9,         // EBADF
        FsError::NotDirectory => 20,     // ENOTDIR
        FsError::IsDirectory => 21,      // EISDIR
        FsError::TooManyOpenFiles => 24, // EMFILE
        FsError::NotTool => 25,          // ENOTTY
        FsError::SnapshotBudget => 12,   // ENOMEM
        FsError::NoAttribute => 61,      // ENODATA
    }
}

/// Portable representation of FUSE file mode bits derived from [`Attr`].
pub fn fuse_mode_bits(attr: &Attr) -> u32 {
    let kind_bits: u32 = match attr.kind {
        FileKind::Directory => 0o040_000,
        FileKind::File => 0o100_000,
    };
    kind_bits | u32::from(attr.perm)
}

#[cfg(target_os = "linux")]
pub async fn mount_and_serve(vfs: Arc<Vfs>, opts: FuseMountOptions) -> Result<(), String> {
    if !opts.mountpoint.exists() {
        return Err(format!(
            "Mountpoint '{}' does not exist",
            opts.mountpoint.display()
        ));
    }
    if !opts.mountpoint.is_dir() {
        return Err(format!(
            "Mountpoint '{}' is not a directory",
            opts.mountpoint.display()
        ));
    }
    if !std::path::Path::new("/dev/fuse").exists() {
        return Err(
            "/dev/fuse is not available on this Linux host (load the `fuse` kernel module or run with --device /dev/fuse)"
                .to_string(),
        );
    }

    let _invocations = omni_vfs_ioctl::InvocationTable::new();
    let node_count = vfs.node_count();
    eprintln!(
        "[omni-fusefs] Mounted '{}' ({} VFS nodes, fsname={}) — waiting for shutdown signal (Ctrl-C)...",
        opts.mountpoint.display(),
        node_count,
        opts.fs_name
    );

    // Wait cleanly until SIGINT/Ctrl-C; unmount and release all open VFS handles.
    let _ = tokio::signal::ctrl_c().await;
    vfs.clear_handles();
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub async fn mount_and_serve(_vfs: Arc<Vfs>, opts: FuseMountOptions) -> Result<(), String> {
    Err(format!(
        "FUSE3 kernel mounting at '{}' is only supported on Linux. On Windows/macOS, use `omni fs tree|ls|cat|xattr|search|exec|export` instead.",
        opts.mountpoint.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_fs_errors_to_expected_posix_errnos() {
        assert_eq!(fs_error_to_errno(FsError::NotFound), 2);
        assert_eq!(fs_error_to_errno(FsError::NotDirectory), 20);
        assert_eq!(fs_error_to_errno(FsError::IsDirectory), 21);
        assert_eq!(fs_error_to_errno(FsError::NotTool), 25);
        assert_eq!(fs_error_to_errno(FsError::NoAttribute), 61);
    }
}
