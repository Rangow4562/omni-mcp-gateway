//! Linux FUSE3 adapter for `omni-vfs` (P0-1).
//!
//! Acquires `/dev/fuse` via `fusermount3` (`socketpair(AF_UNIX, SOCK_SEQPACKET)` + `SCM_RIGHTS`)
//! with root `libc::mount` fallback, runs a concurrent async request loop dispatching FUSE 7.31
//! frames through [`omni_vfs_ioctl::fuse_wire::dispatch_fuse_frame`], and cleanly unmounts on
//! `SIGINT`/`SIGTERM`.
//!
//! All Linux kernel bindings are strictly gated behind `#[cfg(target_os = "linux")]` with
//! clean non-Linux stubs so `--all-features` stays green on Windows, macOS, and Linux.

use omni_vfs::{Attr, FileKind, FsError, Vfs};
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::Poll;
use tokio::sync::Notify;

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
    omni_vfs_ioctl::fuse_wire::fs_error_to_errno(err)
}

/// Portable representation of FUSE file mode bits derived from [`Attr`].
pub fn fuse_mode_bits(attr: &Attr) -> u32 {
    let kind_bits: u32 = match attr.kind {
        FileKind::Directory => 0o040_000,
        FileKind::File => 0o100_000,
    };
    kind_bits | u32::from(attr.perm)
}

/// Sanitizes `fs_name` for FUSE mount option safety (strips commas, whitespace, and NULs).
pub fn sanitize_fs_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    if cleaned.is_empty() {
        "omni-mcp".to_string()
    } else {
        cleaned
    }
}

/// Races `fut` against an atomic+`Notify` shutdown trigger without requiring `tokio/macros`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
async fn race_shutdown<F, T>(
    shutdown_flag: &AtomicBool,
    shutdown_notify: &Notify,
    fut: F,
) -> Option<T>
where
    F: Future<Output = T>,
{
    let mut notified = std::pin::pin!(shutdown_notify.notified());
    let mut fut = std::pin::pin!(fut);
    std::future::poll_fn(|cx| {
        if notified.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        if shutdown_flag.load(Ordering::Acquire) {
            return Poll::Ready(None);
        }
        match fut.as_mut().poll(cx) {
            Poll::Ready(val) => Poll::Ready(Some(val)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

#[cfg(target_os = "linux")]
mod linux_fuse {
    use super::{race_shutdown, sanitize_fs_name, FuseMountOptions};
    use omni_vfs::Vfs;
    use omni_vfs_ioctl::fuse_wire::dispatch_fuse_frame;
    use omni_vfs_ioctl::InvocationTable;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::path::Path;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tokio::io::unix::AsyncFd;
    use tokio::signal::unix::{signal, SignalKind};
    use tokio::sync::{Notify, Semaphore};

    /// Read buffer sized for 128 KiB max pages + 4 KiB header headroom.
    const FUSE_READ_BUF_LEN: usize = 135_168;
    /// Maximum concurrent in-flight FUSE request tasks.
    const MAX_CONCURRENT_REQUESTS: usize = 64;

    struct MountedFuse {
        fd: OwnedFd,
        used_fusermount: bool,
    }

    fn set_cloexec(fd: RawFd) -> Result<(), String> {
        // SAFETY: `fd` is a valid open file descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(format!(
                "fcntl(F_GETFD) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `fd` is valid and `FD_CLOEXEC` is a standard descriptor flag.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(format!(
                "fcntl(F_SETFD) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn set_nonblocking(fd: RawFd) -> Result<(), String> {
        // SAFETY: `fd` is a valid open file descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(format!(
                "fcntl(F_GETFL) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `fd` is valid and `O_NONBLOCK` is a standard file status flag.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(format!(
                "fcntl(F_SETFL, O_NONBLOCK) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    #[allow(clippy::useless_conversion)]
    fn recv_fd_scm_rights(sock_fd: RawFd) -> Result<OwnedFd, String> {
        let mut data = [0u8; 16];
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: data.len(),
        };
        // SAFETY: `CMSG_SPACE` is a pure size calculation for one `RawFd`.
        let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize };
        let mut cmsg_buf = vec![0u8; cmsg_space.max(64)];
        // SAFETY: `msghdr` is a plain C struct; zero-initialization is portable across glibc & musl.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1usize.try_into().unwrap();
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_buf.len().try_into().unwrap();

        // SAFETY: `sock_fd` is a valid AF_UNIX socketpair endpoint and `msg` references live buffers.
        let rc = unsafe { libc::recvmsg(sock_fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc < 0 {
            return Err(format!(
                "recvmsg(SCM_RIGHTS) from fusermount3 failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        // SAFETY: `CMSG_LEN` is a pure size calculation for one `RawFd`.
        let min_cmsg_len = unsafe { libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize };
        // SAFETY: `CMSG_FIRSTHDR` / `CMSG_NXTHDR` walk the initialized `msg_control` buffer.
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        while !cmsg.is_null() {
            // SAFETY: `cmsg` is non-null and aligned within `cmsg_buf`.
            let hdr = unsafe { *cmsg };
            let cmsg_len = usize::try_from(hdr.cmsg_len).unwrap_or(0);
            if hdr.cmsg_level == libc::SOL_SOCKET
                && hdr.cmsg_type == libc::SCM_RIGHTS
                && cmsg_len >= min_cmsg_len
            {
                // SAFETY: `CMSG_DATA` points to the received `RawFd` payload.
                let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
                let mut raw_fd: RawFd = -1;
                // SAFETY: `raw_fd` is valid unaliased stack storage of `size_of::<RawFd>()` bytes.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        data_ptr,
                        (&mut raw_fd as *mut RawFd).cast::<u8>(),
                        std::mem::size_of::<RawFd>(),
                    );
                }
                if raw_fd >= 0 {
                    let _ = set_cloexec(raw_fd);
                    // SAFETY: `raw_fd` was freshly transferred into this process via SCM_RIGHTS.
                    return Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) });
                }
            }
            // SAFETY: Advances to next control message header inside `msg_control`.
            cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
        }
        Err("fusermount3 did not pass a /dev/fuse file descriptor via SCM_RIGHTS".to_string())
    }

    fn mount_via_fusermount(opts: &FuseMountOptions) -> Result<MountedFuse, String> {
        let mut sv: [RawFd; 2] = [-1; 2];
        // SAFETY: `sv` is a valid 2-element `RawFd` array.
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, sv.as_mut_ptr()) } < 0
        {
            return Err(format!(
                "socketpair(AF_UNIX, SOCK_SEQPACKET) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `socketpair` returned 0, so both `sv[0]` and `sv[1]` are valid owned fds.
        let parent_sock = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let child_sock = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        // Keep `child_sock` inheritable across exec, but mark `parent_sock` CLOEXEC.
        set_cloexec(parent_sock.as_raw_fd())?;

        let safe_name = sanitize_fs_name(&opts.fs_name);
        let mut mount_opts = format!("ro,fsname={safe_name}");
        if opts.allow_other {
            mount_opts.push_str(",allow_other");
        }

        let mut last_spawn_err = None;
        let mut child_opt = None;
        for bin in ["fusermount3", "fusermount"] {
            match Command::new(bin)
                .env("_FUSE_COMMFD", child_sock.as_raw_fd().to_string())
                .arg("-o")
                .arg(&mount_opts)
                .arg("--")
                .arg(&opts.mountpoint)
                .spawn()
            {
                Ok(child) => {
                    child_opt = Some((bin, child));
                    break;
                }
                Err(e) => last_spawn_err = Some(format!("{bin}: {e}")),
            }
        }
        // Close parent's copy of child endpoint immediately so recvmsg detects early exit.
        drop(child_sock);

        let Some((bin, mut child)) = child_opt else {
            return Err(format!(
                "Failed to spawn fusermount3/fusermount: {}",
                last_spawn_err.unwrap_or_else(|| "not found".to_string())
            ));
        };

        let fd_res = recv_fd_scm_rights(parent_sock.as_raw_fd());
        let status = child
            .wait()
            .map_err(|e| format!("Failed waiting for {bin}: {e}"))?;
        if !status.success() {
            return Err(format!(
                "{bin} exited with status {status} while mounting '{}'",
                opts.mountpoint.display()
            ));
        }
        let fd = fd_res?;
        Ok(MountedFuse {
            fd,
            used_fusermount: true,
        })
    }

    fn mount_direct_root(opts: &FuseMountOptions) -> Result<MountedFuse, String> {
        let dev_fuse = CString::new("/dev/fuse").unwrap();
        // SAFETY: `dev_fuse` is NUL-terminated; flags are valid open(2) flags.
        let raw_fd = unsafe { libc::open(dev_fuse.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if raw_fd < 0 {
            return Err(format!(
                "open(/dev/fuse) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `raw_fd` was just opened by `libc::open`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mp_cstr = CString::new(opts.mountpoint.as_os_str().as_bytes())
            .map_err(|_| "Mountpoint path contains interior NUL byte".to_string())?;
        // SAFETY: `libc::stat` is a plain C struct; zero-initialization is portable.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `mp_cstr` is NUL-terminated and `st` is valid writable storage.
        if unsafe { libc::stat(mp_cstr.as_ptr(), &mut st) } < 0 {
            return Err(format!(
                "stat('{}') failed: {}",
                opts.mountpoint.display(),
                std::io::Error::last_os_error()
            ));
        }
        let rootmode = st.st_mode & libc::S_IFMT;
        // SAFETY: `getuid` and `getgid` are always safe syscalls.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };

        let safe_name = sanitize_fs_name(&opts.fs_name);
        let source = CString::new(safe_name).unwrap();
        let fstype = CString::new("fuse").unwrap();
        let mut opt_str = format!(
            "fd={},rootmode={:o},user_id={},group_id={}",
            fd.as_raw_fd(),
            rootmode,
            uid,
            gid
        );
        if opts.allow_other {
            opt_str.push_str(",allow_other");
        }
        let opt_cstr = CString::new(opt_str).unwrap();

        // SAFETY: All CStrings are NUL-terminated and live for the duration of `libc::mount`.
        let rc = unsafe {
            libc::mount(
                source.as_ptr(),
                mp_cstr.as_ptr(),
                fstype.as_ptr(),
                libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
                opt_cstr.as_ptr().cast(),
            )
        };
        if rc < 0 {
            return Err(format!(
                "mount(fuse, '{}') failed: {}",
                opts.mountpoint.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(MountedFuse {
            fd,
            used_fusermount: false,
        })
    }

    fn unmount_mountpoint(mountpoint: &Path, prefer_fusermount: bool) {
        if prefer_fusermount {
            for bin in ["fusermount3", "fusermount"] {
                if let Ok(status) = Command::new(bin)
                    .arg("-u")
                    .arg("-z")
                    .arg("--")
                    .arg(mountpoint)
                    .status()
                {
                    if status.success() {
                        return;
                    }
                }
            }
        }
        if let Ok(mp_cstr) = CString::new(mountpoint.as_os_str().as_bytes()) {
            // SAFETY: `mp_cstr` is NUL-terminated; `MNT_DETACH` performs clean lazy unmount.
            let _ = unsafe { libc::umount2(mp_cstr.as_ptr(), libc::MNT_DETACH) };
        }
    }

    async fn write_fuse_reply(async_fd: &AsyncFd<OwnedFd>, reply: &[u8]) {
        loop {
            let Ok(mut guard) = async_fd.writable().await else {
                return;
            };
            // SAFETY: `async_fd` owns a valid open `/dev/fuse` fd and `reply` is a live slice.
            let rc = unsafe {
                libc::write(
                    async_fd.get_ref().as_raw_fd(),
                    reply.as_ptr().cast(),
                    reply.len(),
                )
            };
            if rc >= 0 {
                return;
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => {
                    guard.clear_ready();
                    continue;
                }
                // ENOENT means the kernel already interrupted/aborted this request; harmless.
                Some(libc::ENOENT) | Some(libc::ENODEV) => return,
                _ => return,
            }
        }
    }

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
        if !Path::new("/dev/fuse").exists() {
            return Err(
                "/dev/fuse is not available on this Linux host (load the `fuse` kernel module or run with --device /dev/fuse)"
                    .to_string(),
            );
        }

        let mounted = match mount_via_fusermount(&opts) {
            Ok(m) => m,
            Err(fm_err) => mount_direct_root(&opts).map_err(|root_err| {
                format!(
                    "Failed mounting FUSE3 at '{}': fusermount3 failed ({fm_err}); direct mount fallback failed ({root_err})",
                    opts.mountpoint.display()
                )
            })?,
        };

        set_nonblocking(mounted.fd.as_raw_fd())?;
        // SAFETY: `mounted.fd` is an `OwnedFd` uniquely owned by `AsyncFd` and remains valid,
        // open, and non-blocking for the entire lifetime of the registration.
        let async_fd = Arc::new(
            unsafe { AsyncFd::register(mounted.fd) }
                .map_err(|e| format!("Failed registering /dev/fuse with tokio epoll: {e}"))?,
        );
        let invocations = Arc::new(InvocationTable::new());
        let inflight_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));

        eprintln!(
            "[omni-fusefs] Mounted '{}' ({} VFS nodes, fsname={}, mode=ro) — serving live FUSE 7.31...",
            opts.mountpoint.display(),
            vfs.node_count(),
            sanitize_fs_name(&opts.fs_name)
        );

        let mut sigterm = signal(SignalKind::terminate())
            .map_err(|e| format!("Failed installing SIGTERM handler: {e}"))?;
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());

        let sf1 = shutdown_flag.clone();
        let sn1 = shutdown_notify.clone();
        let ctrl_c_task = tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                sf1.store(true, Ordering::Release);
                sn1.notify_waiters();
            }
        });
        let sf2 = shutdown_flag.clone();
        let sn2 = shutdown_notify.clone();
        let sigterm_task = tokio::spawn(async move {
            let _ = sigterm.recv().await;
            sf2.store(true, Ordering::Release);
            sn2.notify_waiters();
        });

        let mut read_buf = vec![0u8; FUSE_READ_BUF_LEN];

        loop {
            let Some(Ok(first_permit)) = race_shutdown(
                &shutdown_flag,
                &shutdown_notify,
                inflight_sem.clone().acquire_owned(),
            )
            .await
            else {
                break;
            };
            let Some(readable) =
                race_shutdown(&shutdown_flag, &shutdown_notify, async_fd.readable()).await
            else {
                drop(first_permit);
                break;
            };
            let mut guard = match readable {
                Ok(g) => g,
                Err(_) => break,
            };

            let mut pending_permit = Some(first_permit);
            let mut should_exit = false;
            // Drain available FUSE frames until EAGAIN or concurrency budget is saturated.
            loop {
                let permit = match pending_permit.take() {
                    Some(p) => p,
                    None => match inflight_sem.clone().try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                // SAFETY: `async_fd` owns a valid `/dev/fuse` fd and `read_buf` is valid writable storage.
                let n = unsafe {
                    libc::read(
                        async_fd.get_ref().as_raw_fd(),
                        read_buf.as_mut_ptr().cast(),
                        read_buf.len(),
                    )
                };
                if n > 0 {
                    let frame = read_buf[..n as usize].to_vec();
                    let vfs_c = vfs.clone();
                    let inv_c = invocations.clone();
                    let fd_c = async_fd.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Some(reply) = dispatch_fuse_frame(&vfs_c, &inv_c, &frame).await {
                            write_fuse_reply(&fd_c, &reply).await;
                        }
                    });
                    continue;
                }
                drop(permit);
                if n == 0 {
                    should_exit = true;
                    break;
                }
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EAGAIN) => {
                        guard.clear_ready();
                        break;
                    }
                    Some(libc::EINTR) | Some(libc::ENOENT) => continue,
                    Some(libc::ENODEV) => {
                        should_exit = true;
                        break;
                    }
                    _ => {
                        should_exit = true;
                        break;
                    }
                }
            }
            if should_exit {
                break;
            }
        }

        ctrl_c_task.abort();
        sigterm_task.abort();
        unmount_mountpoint(&opts.mountpoint, mounted.used_fusermount);
        drop(async_fd);
        vfs.clear_handles();
        invocations.clear();
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub async fn mount_and_serve(vfs: Arc<Vfs>, opts: FuseMountOptions) -> Result<(), String> {
    linux_fuse::mount_and_serve(vfs, opts).await
}

#[cfg(not(target_os = "linux"))]
pub async fn mount_and_serve(_vfs: Arc<Vfs>, opts: FuseMountOptions) -> Result<(), String> {
    Err(format!(
        "FUSE3 kernel mounting at '{}' is only supported on Linux. On Windows/macOS, use `omni fs serve-webdav` or `omni fs tree|ls|cat|xattr|search|exec|export` instead.",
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

    #[test]
    fn sanitizes_fs_name_against_option_injection() {
        assert_eq!(
            sanitize_fs_name("omni-mcp,allow_other"),
            "omni-mcpallow_other"
        );
        assert_eq!(sanitize_fs_name(",,, "), "omni-mcp");
        assert_eq!(sanitize_fs_name("prod_vfs-1.0"), "prod_vfs-1.0");
    }

    #[test]
    fn race_shutdown_cancels_pending_future_without_tokio_macros() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("current_thread runtime");
        rt.block_on(async {
            let flag = Arc::new(AtomicBool::new(false));
            let notify = Arc::new(Notify::new());

            // Ready future completes normally before shutdown.
            let val = race_shutdown(&flag, &notify, async { 42usize }).await;
            assert_eq!(val, Some(42));

            // Pending future is interrupted when shutdown fires.
            let f2 = flag.clone();
            let n2 = notify.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                f2.store(true, Ordering::Release);
                n2.notify_waiters();
            });
            let cancelled: Option<()> =
                race_shutdown(&flag, &notify, std::future::pending::<()>()).await;
            assert_eq!(cancelled, None);

            // Already-set shutdown flag short-circuits immediately.
            let immediate = race_shutdown(&flag, &notify, async { 7usize }).await;
            assert_eq!(immediate, None);
        });
    }
}
