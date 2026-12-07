//! Standalone static-friendly `omni-fs-helper` binary for Linux guests and FUSE3 mounts.

fn main() {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    std::process::exit(omni_vfs_ioctl::run_helper_cli(&args));
}
