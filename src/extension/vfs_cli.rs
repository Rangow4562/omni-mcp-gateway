//! Cross-platform `omni fs`, Linux `omni mount`, `omni virtiofs`, and `__vfs-helper` CLI handlers (v7.1.0).

use crate::extension::vfs_bridge::{
    global_vfs_metrics, spawn_event_bus_invalidator, OmniGatewayVfsBackend, RemoteMcpVfsBackend,
    VfsMutationPolicy, VfsScope,
};
use crate::models::SessionMode;
use crate::upstream::http::HttpUpstreamSession;
use omni_vfs::backend::VfsBackend;
use omni_vfs::json::JsonValue as VfsJsonValue;
use omni_vfs::{FileKind, OpenLimits, ToolStatus, Vfs, ROOT};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

struct CommonVfsFlags {
    group: Option<String>,
    service: Option<String>,
    proxy: bool,
    url: Option<String>,
    bearer_env: Option<String>,
    mutation_policy: Option<String>,
    allow_loopback: bool,
}

fn parse_common_flags(args: &[String]) -> (CommonVfsFlags, Vec<String>) {
    let mut flags = CommonVfsFlags {
        group: None,
        service: None,
        proxy: false,
        url: None,
        bearer_env: None,
        mutation_policy: None,
        allow_loopback: true,
    };
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--group" | "-g" if i + 1 < args.len() => {
                flags.group = Some(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--group=") => {
                flags.group = Some(s.trim_start_matches("--group=").to_string());
                i += 1;
            }
            "--service" | "-s" if i + 1 < args.len() => {
                flags.service = Some(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--service=") => {
                flags.service = Some(s.trim_start_matches("--service=").to_string());
                i += 1;
            }
            "--proxy" => {
                flags.proxy = true;
                i += 1;
            }
            "--url" if i + 1 < args.len() => {
                flags.url = Some(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--url=") => {
                flags.url = Some(s.trim_start_matches("--url=").to_string());
                i += 1;
            }
            "--bearer-env" if i + 1 < args.len() => {
                flags.bearer_env = Some(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--bearer-env=") => {
                flags.bearer_env = Some(s.trim_start_matches("--bearer-env=").to_string());
                i += 1;
            }
            "--mutation-policy" if i + 1 < args.len() => {
                flags.mutation_policy = Some(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--mutation-policy=") => {
                flags.mutation_policy =
                    Some(s.trim_start_matches("--mutation-policy=").to_string());
                i += 1;
            }
            "--no-loopback" => {
                flags.allow_loopback = false;
                i += 1;
            }
            _ => {
                positional.push(args[i].clone());
                i += 1;
            }
        }
    }
    (flags, positional)
}

type BuiltVfsBackend = (
    Arc<dyn VfsBackend>,
    Option<Arc<crate::server::ProductionGatewayContext>>,
);

fn build_backend(
    flags: &CommonVfsFlags,
    default_policy: VfsMutationPolicy,
) -> Result<BuiltVfsBackend, String> {
    let policy = VfsMutationPolicy::resolve(flags.mutation_policy.as_deref(), default_policy)?;
    if let Some(ref url) = flags.url {
        let bearer_ref = flags.bearer_env.as_ref().map(|e| format!("env:{e}"));
        let secrets_dir = std::env::temp_dir().join("omni-vfs-secrets");
        // Read remote VFS knobs directly from env (do NOT call `OmniConfig::from_env()`,
        // which eagerly creates `OMNI_DATA_DIR` on disk).
        let remote_timeout_ms = std::env::var("OMNI_VFS_REMOTE_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(30_000);
        let max_response_bytes = std::env::var("OMNI_VFS_MAX_RESPONSE_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(16 * 1024 * 1024);
        let max_inflight = std::env::var("OMNI_VFS_REMOTE_MAX_INFLIGHT")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map(|n| n.clamp(1, 256))
            .unwrap_or(16);
        let session = HttpUpstreamSession::new(
            "remote-mcp",
            url.clone(),
            bearer_ref,
            BTreeMap::new(),
            SessionMode::Stateful,
            secrets_dir,
            remote_timeout_ms,
            flags.allow_loopback,
        )
        .with_max_response_bytes(max_response_bytes);
        let backend = RemoteMcpVfsBackend::from_http("remote-mcp", session, policy, max_inflight);
        return Ok((Arc::new(backend), None));
    }

    let ctx = Arc::new(crate::server::get_gateway_context().clone());
    let scope = if let Some(ref g) = flags.group {
        VfsScope::ToolGroup(g.clone())
    } else if let Some(ref s) = flags.service {
        VfsScope::Service(s.clone())
    } else if flags.proxy {
        VfsScope::OmniProxy
    } else {
        VfsScope::Fleet
    };
    let backend = OmniGatewayVfsBackend::new(ctx.clone(), scope, policy, "vfs-cli");
    Ok((Arc::new(backend), Some(ctx)))
}

fn helper_executable_path() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("omni-fs-helper"))
}

fn run_async<F, T>(fut: F) -> Result<T, String>
where
    F: std::future::Future<Output = Result<T, String>>,
{
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Failed to create tokio runtime: {e}"))?;
    rt.block_on(fut)
}

/// Dispatches `omni __vfs-helper ...` without initializing DB/WAL.
pub fn run_vfs_helper(args: &[String]) -> i32 {
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    #[cfg(any(feature = "vfs-fuse", feature = "vfs-virtiofs"))]
    {
        omni_vfs_ioctl::run_helper_cli(&os_args)
    }
    #[cfg(not(any(feature = "vfs-fuse", feature = "vfs-virtiofs")))]
    {
        if os_args.first().and_then(|s| s.to_str()) == Some("search") && os_args.len() >= 2 {
            match omni_vfs::search::run(Path::new(&os_args[1]), &os_args[2..]) {
                Ok(_) => 0,
                Err(e) => {
                    eprintln!("__vfs-helper search error: {e}");
                    2
                }
            }
        } else {
            eprintln!("__vfs-helper invoke requires `--features vfs-fuse` or `--features vfs-virtiofs` on Linux.");
            2
        }
    }
}

/// Dispatches `omni fs {tree, ls, cat, xattr, search, exec, export}`.
pub fn run_vfs_fs(args: &[String]) -> i32 {
    let action = args.first().map(|s| s.as_str()).unwrap_or("help");
    if matches!(action, "help" | "--help" | "-h") {
        println!(
            "Usage: omni fs <subcommand> [options]\n\n\
             Subcommands:\n\
               tree   [--group <slug> | --service <name> | --proxy | --url <url>] [--json]\n\
               ls     [path] [--group <slug> | --service <name> | --url <url>]\n\
               cat    <path> [--group <slug> | --service <name> | --url <url>]\n\
               xattr  <path> [attr_name] [--group <slug> | --service <name> | --url <url>]\n\
               search <query> [--tools|--resources|--skills] [--semantic] [--limit N]\n\
               exec   <tool_path> [--args '<json>'] [--omni-project f1,f2] [--pretty] [--mutation-policy deny|approve|allow]\n\
               export <out_dir> [--group <slug> | --service <name> | --url <url>]"
        );
        return 0;
    }

    let (flags, rest) = parse_common_flags(&args[1..]);
    let (backend, _ctx) = match build_backend(&flags, VfsMutationPolicy::RequireApproval) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("[!] {e}");
            return 1;
        }
    };
    let helper = helper_executable_path();

    let res = run_async(async move {
        let vfs = Vfs::mount(vec![backend], &helper, None).await?;
        match action {
            "tree" => {
                let as_json = rest.iter().any(|a| a == "--json");
                let tree_json = vfs.tree_to_json();
                if as_json {
                    println!("{}", tree_json.to_string_pretty());
                } else {
                    print_ascii_tree(&tree_json, "", true);
                }
                Ok(0)
            }
            "ls" => {
                let target = rest
                    .iter()
                    .find(|a| !a.starts_with('-'))
                    .map(|s| s.as_str())
                    .unwrap_or("/");
                let ino = vfs
                    .resolve_path(target)
                    .map_err(|e| format!("{target}: {e}"))?;
                let entries = vfs.readdir(ino, 0).map_err(|e| format!("{target}: {e}"))?;
                for entry in entries {
                    if entry.name == "." || entry.name == ".." {
                        continue;
                    }
                    let suffix = if entry.kind == FileKind::Directory {
                        "/"
                    } else {
                        ""
                    };
                    println!("{}{}", entry.name, suffix);
                }
                Ok(0)
            }
            "cat" => {
                let target = rest
                    .iter()
                    .find(|a| !a.starts_with('-'))
                    .ok_or_else(|| "Usage: omni fs cat <path>".to_string())?;
                let bytes = vfs
                    .read_path(target)
                    .await
                    .map_err(|e| format!("{target}: {e}"))?;
                use std::io::Write;
                let mut stdout = std::io::stdout().lock();
                stdout.write_all(&bytes).map_err(|e| e.to_string())?;
                Ok(0)
            }
            "xattr" => {
                let mut pos = rest.iter().filter(|a| !a.starts_with('-'));
                let target = pos
                    .next()
                    .ok_or_else(|| "Usage: omni fs xattr <path> [attr_name]".to_string())?;
                let attr_name = pos.next();
                let ino = vfs
                    .resolve_path(target)
                    .map_err(|e| format!("{target}: {e}"))?;
                if let Some(name) = attr_name {
                    let val = vfs
                        .getxattr(ino, OsStr::new(name))
                        .map_err(|e| format!("{target} ({name}): {e}"))?;
                    println!("{}", String::from_utf8_lossy(&val));
                } else {
                    let names = vfs.listxattr(ino).map_err(|e| format!("{target}: {e}"))?;
                    for name in names {
                        let val = vfs
                            .getxattr(ino, OsStr::new(name))
                            .map(|b| String::from_utf8_lossy(&b).into_owned())
                            .unwrap_or_default();
                        println!("{name}={val}");
                    }
                }
                Ok(0)
            }
            "search" => {
                let mut ns: Option<&str> = None;
                let mut semantic = false;
                let mut limit: usize = 25;
                let mut query_parts = Vec::new();
                let mut i = 0;
                while i < rest.len() {
                    match rest[i].as_str() {
                        "--tools" => {
                            ns = Some("tools");
                            i += 1;
                        }
                        "--resources" => {
                            ns = Some("resources");
                            i += 1;
                        }
                        "--skills" => {
                            ns = Some("skills");
                            i += 1;
                        }
                        "--semantic" => {
                            semantic = true;
                            i += 1;
                        }
                        "--limit" if i + 1 < rest.len() => {
                            limit = rest[i + 1].parse().unwrap_or(25);
                            i += 2;
                        }
                        other => {
                            query_parts.push(other.to_string());
                            i += 1;
                        }
                    }
                }
                let query = query_parts.join(" ");
                if query.trim().is_empty() {
                    return Err(
                        "Usage: omni fs search <query> [--tools|--resources|--skills] [--semantic]"
                            .to_string(),
                    );
                }
                let hits = vfs.search_paths(&query, ns, semantic, limit).await?;
                for hit in hits {
                    println!("{hit}");
                }
                Ok(0)
            }
            "exec" => {
                let mut tool_path: Option<String> = None;
                let mut raw_args = "{}".to_string();
                let mut projection: Option<Vec<String>> = None;
                let mut timeout: Option<std::time::Duration> = None;
                let mut pretty = false;
                let mut i = 0;
                while i < rest.len() {
                    match rest[i].as_str() {
                        "--args" if i + 1 < rest.len() => {
                            raw_args = rest[i + 1].clone();
                            i += 2;
                        }
                        other if other.starts_with("--args=") => {
                            raw_args = other.trim_start_matches("--args=").to_string();
                            i += 1;
                        }
                        "--timeout-ms" if i + 1 < rest.len() => {
                            let ms: u64 = rest[i + 1].parse().map_err(|_| {
                                format!("Invalid --timeout-ms value '{}'", rest[i + 1])
                            })?;
                            timeout = Some(std::time::Duration::from_millis(ms));
                            i += 2;
                        }
                        "--omni-project" if i + 1 < rest.len() => {
                            let fields: Vec<String> = rest[i + 1]
                                .split(',')
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect();
                            if !fields.is_empty() {
                                projection = Some(fields);
                            }
                            i += 2;
                        }
                        "--pretty" => {
                            pretty = true;
                            i += 1;
                        }
                        other if other.starts_with("--omni-project=") => {
                            let val = other.trim_start_matches("--omni-project=");
                            let fields: Vec<String> = val
                                .split(',')
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect();
                            if !fields.is_empty() {
                                projection = Some(fields);
                            }
                            i += 1;
                        }
                        other if !other.starts_with('-') && tool_path.is_none() => {
                            tool_path = Some(other.to_string());
                            i += 1;
                        }
                        other if other.starts_with('-') => {
                            return Err(format!(
                                "Unknown option '{other}' for `omni fs exec`. Run `omni fs --help` for usage."
                            ));
                        }
                        _ => {
                            i += 1;
                        }
                    }
                }
                let target = tool_path.ok_or_else(|| {
                    "Usage: omni fs exec <tool_path> [--args '<json>'] [--omni-project f1,f2] [--pretty]"
                        .to_string()
                })?;
                let parsed_args = VfsJsonValue::parse(&raw_args)
                    .map_err(|e| format!("Invalid --args JSON: {e}"))?;
                let out = vfs
                    .exec_tool_path(&target, parsed_args, timeout, projection)
                    .await
                    .map_err(|e| format!("{target}: {e}"))?;
                let raw_text = String::from_utf8_lossy(&out.bytes).into_owned();
                if pretty {
                    if let Ok(v) = VfsJsonValue::parse(&raw_text) {
                        println!("{}", v.to_string_pretty());
                    } else {
                        println!("{raw_text}");
                    }
                } else {
                    println!("{raw_text}");
                }
                Ok(if out.status == ToolStatus::Error {
                    1
                } else {
                    0
                })
            }
            "export" => {
                let out_dir = rest
                    .iter()
                    .find(|a| !a.starts_with('-'))
                    .ok_or_else(|| "Usage: omni fs export <out_dir>".to_string())?;
                let out_path = Path::new(out_dir);
                std::fs::create_dir_all(out_path)
                    .map_err(|e| format!("Failed creating '{}': {e}", out_path.display()))?;
                let count = export_vfs_tree(&vfs, ROOT, out_path).await?;
                println!("Exported {} VFS files to '{}'", count, out_path.display());
                Ok(0)
            }
            other => Err(format!(
                "Unknown `omni fs` subcommand '{other}'. Run `omni fs --help` for usage."
            )),
        }
    });

    match res {
        Ok(code) => code,
        Err(e) => {
            eprintln!("[!] {e}");
            1
        }
    }
}

fn print_ascii_tree(node: &VfsJsonValue, prefix: &str, is_root: bool) {
    let name = node.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let kind = node.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    if is_root {
        println!("{name}");
    }
    if let Some(children) = node.get("children").and_then(|v| v.as_array()) {
        for (idx, child) in children.iter().enumerate() {
            let last = idx + 1 == children.len();
            let branch = if last { "└── " } else { "├── " };
            let cname = child.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let ckind = child.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let suffix = if ckind == "directory" { "/" } else { "" };
            println!("{prefix}{branch}{cname}{suffix}");
            let next_prefix = format!("{prefix}{}", if last { "    " } else { "│   " });
            if ckind == "directory" {
                print_ascii_tree(child, &next_prefix, false);
            }
        }
    }
    let _ = kind;
}

fn export_vfs_tree<'a>(
    vfs: &'a Vfs,
    ino: u64,
    dir_path: &'a Path,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<usize, String>> + 'a>> {
    Box::pin(async move {
        let mut exported = 0usize;
        let entries: Vec<(String, u64, FileKind)> = vfs
            .readdir(ino, 0)
            .map_err(|e| e.to_string())?
            .filter(|e| e.name != "." && e.name != "..")
            .map(|e| (e.name.to_string(), e.ino, e.kind))
            .collect();
        for (name, child_ino, kind) in entries {
            // Sanitize Windows-unsafe characters when exporting snapshots cross-platform
            let safe_name: String = name
                .chars()
                .map(|c| {
                    if matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*' | '\\') {
                        '_'
                    } else {
                        c
                    }
                })
                .collect();
            let child_path = dir_path.join(&safe_name);
            if kind == FileKind::Directory {
                std::fs::create_dir_all(&child_path).map_err(|e| e.to_string())?;
                exported += export_vfs_tree(vfs, child_ino, &child_path).await?;
            } else {
                let opened = vfs.open(child_ino).await.map_err(|e| e.to_string())?;
                let attr = vfs
                    .attr(child_ino, Some(opened.fh))
                    .map_err(|e| e.to_string())?;
                let mut bytes = Vec::new();
                let mut offset = 0u64;
                while offset < attr.size {
                    let chunk = vfs
                        .read(child_ino, opened.fh, offset, 65536)
                        .map_err(|e| e.to_string())?;
                    if chunk.as_ref().is_empty() {
                        break;
                    }
                    bytes.extend_from_slice(chunk.as_ref());
                    offset += chunk.as_ref().len() as u64;
                }
                vfs.release(child_ino, opened.fh);
                std::fs::write(&child_path, &bytes).map_err(|e| e.to_string())?;
                exported += 1;
            }
        }
        Ok(exported)
    })
}

/// Dispatches `omni mount <mountpoint> [...]` (default policy: `require-approval`).
pub fn run_vfs_mount(args: &[String]) -> i32 {
    let (flags, rest) = parse_common_flags(args);
    let mountpoint = match rest.iter().find(|a| !a.starts_with('-')) {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("Usage: omni mount <mountpoint> [--group <slug> | --service <name> | --proxy | --url <url>] [--mutation-policy deny|approve|allow] [--allow-other]");
            return 2;
        }
    };
    let allow_other = rest.iter().any(|a| a == "--allow-other");
    let (backend, ctx_opt) = match build_backend(&flags, VfsMutationPolicy::RequireApproval) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("[!] {e}");
            return 1;
        }
    };
    let helper = helper_executable_path();

    #[cfg(feature = "vfs-fuse")]
    {
        let res = run_async(async move {
            let vfs = Vfs::mount(vec![backend], &helper, None).await?;
            let _invalidator = ctx_opt.map(|ctx| spawn_event_bus_invalidator(ctx, vfs.clone()));
            global_vfs_metrics()
                .mounts_active
                .fetch_add(1, Ordering::Relaxed);
            let mut opts = omni_fusefs::FuseMountOptions::new(mountpoint);
            opts.allow_other = allow_other;
            let result = omni_fusefs::mount_and_serve(vfs, opts).await;
            global_vfs_metrics()
                .mounts_active
                .fetch_sub(1, Ordering::Relaxed);
            result
        });
        match res {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("[!] {e}");
                1
            }
        }
    }
    #[cfg(not(feature = "vfs-fuse"))]
    {
        let _ = (mountpoint, allow_other, backend, ctx_opt, helper);
        eprintln!("[!] `omni mount` requires building with `--features vfs-fuse` (Linux only). Use `omni fs` on Windows/macOS.");
        1
    }
}

/// Dispatches `omni virtiofs <socket_path> [...]` (default policy: `deny`).
pub fn run_vfs_virtiofs(args: &[String]) -> i32 {
    let (flags, rest) = parse_common_flags(args);
    let mut socket_path: Option<PathBuf> = None;
    let mut tag = "omni-mcp".to_string();
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--tag" if i + 1 < rest.len() => {
                tag = rest[i + 1].clone();
                i += 2;
            }
            other if !other.starts_with('-') && socket_path.is_none() => {
                socket_path = Some(PathBuf::from(other));
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    let socket_path = match socket_path {
        Some(p) => p,
        None => {
            eprintln!("Usage: omni virtiofs <socket_path> [--tag <tag>] [--group <slug> | --service <name> | --proxy | --url <url>] [--mutation-policy deny|approve|allow]");
            return 2;
        }
    };
    let (backend, ctx_opt) = match build_backend(&flags, VfsMutationPolicy::Deny) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("[!] {e}");
            return 1;
        }
    };
    let helper = helper_executable_path();

    #[cfg(feature = "vfs-virtiofs")]
    {
        let res = run_async(async move {
            let mut opts = omni_virtiofs::VirtioFsOptions::new(socket_path);
            opts.tag = tag;
            let cfg = crate::config::OmniConfig::from_env();
            let limits = OpenLimits {
                handles: cfg.vfs_max_open_handles,
                snapshot_bytes: cfg.vfs_max_snapshot_bytes,
            };
            let vfs = Vfs::mount(vec![backend], &helper, Some(limits)).await?;
            let _invalidator = ctx_opt.map(|ctx| spawn_event_bus_invalidator(ctx, vfs.clone()));
            global_vfs_metrics()
                .mounts_active
                .fetch_add(1, Ordering::Relaxed);
            let result = omni_virtiofs::serve_vhost_user(vfs, opts).await;
            global_vfs_metrics()
                .mounts_active
                .fetch_sub(1, Ordering::Relaxed);
            result
        });
        match res {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("[!] {e}");
                1
            }
        }
    }
    #[cfg(not(feature = "vfs-virtiofs"))]
    {
        let _ = (socket_path, tag, backend, ctx_opt, helper);
        let _ = OpenLimits {
            handles: 0,
            snapshot_bytes: 0,
        };
        eprintln!("[!] `omni virtiofs` requires building with `--features vfs-virtiofs` (Linux only). Use `omni fs` on Windows/macOS.");
        1
    }
}
