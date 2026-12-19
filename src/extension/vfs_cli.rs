//! Cross-platform `omni fs`, Linux `omni mount`, `omni virtiofs`, and `__vfs-helper` CLI handlers (v7.1.0).

use crate::extension::vfs_approval::{
    normalize_vfs_tool_name, VfsApprovalSigner, DEFAULT_VFS_APPROVAL_TTL_SEC,
};
use crate::extension::vfs_bridge::{
    global_vfs_metrics, spawn_event_bus_invalidator, spawn_remote_catalog_watcher,
    OmniGatewayVfsBackend, RemoteMcpVfsBackend, VfsMutationPolicy, VfsScope,
};
use crate::extension::vfs_webdav::{print_webdav_mount_banner, spawn_webdav_server, WebDavConfig};
use crate::json::JsonValue;
use crate::models::SessionMode;
use crate::upstream::http::{validate_upstream_url_and_resolve, HttpUpstreamSession};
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
    Option<Arc<HttpUpstreamSession>>,
);

fn build_backend(
    flags: &CommonVfsFlags,
    default_policy: VfsMutationPolicy,
) -> Result<BuiltVfsBackend, String> {
    let policy = VfsMutationPolicy::resolve(flags.mutation_policy.as_deref(), default_policy)?;
    if let Some(ref url) = flags.url {
        // Validate URL syntax, scheme, SSRF deny-list, and DNS resolution eagerly before
        // constructing any session or runtime so bad/SSRF URLs fail fast with zero FS side effects.
        validate_upstream_url_and_resolve(url, flags.allow_loopback)?;
        let bearer_ref = flags.bearer_env.as_ref().map(|e| {
            let trimmed = e.trim();
            if trimmed.starts_with('{') && trimmed.ends_with('}') {
                trimmed.to_string()
            } else {
                format!("{{env:{trimmed}}}")
            }
        });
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
            PathBuf::new(),
            remote_timeout_ms,
            flags.allow_loopback,
        )
        .with_stateless_auth(true)
        .with_max_response_bytes(max_response_bytes);
        let backend = RemoteMcpVfsBackend::from_http("remote-mcp", session, policy, max_inflight);
        let http_session = backend.http_session();
        return Ok((Arc::new(backend), None, http_session));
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
    Ok((Arc::new(backend), Some(ctx), None))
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

/// Issues a cryptographically signed VFS mutation approval token for `omni fs approve`.
///
/// Supports two modes with zero local DB/WAL side effects:
/// 1. Remote gateway issuance when `--url <url>` is passed (`POST <base>/api/v1/vfs/approve`).
/// 2. Local HMAC-SHA256 signing when `OMNI_VFS_APPROVAL_SECRET` or `OMNI_AUTH_SECRET` is set.
///
/// Fails fast if neither `--url` nor a shared secret environment variable is configured.
pub fn issue_vfs_approval_cli(args: &[String]) -> Result<JsonValue, String> {
    let (flags, rest) = parse_common_flags(args);
    let mut tool_path: Option<String> = None;
    let mut raw_args = "{}".to_string();
    let mut ttl_sec: u64 = DEFAULT_VFS_APPROVAL_TTL_SEC;
    let mut subject: Option<String> = None;
    let mut scope_override: Option<String> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--args" => {
                if i + 1 >= rest.len() {
                    return Err("Missing JSON value after '--args'".to_string());
                }
                raw_args = rest[i + 1].clone();
                i += 2;
            }
            other if other.starts_with("--args=") => {
                raw_args = other.trim_start_matches("--args=").to_string();
                i += 1;
            }
            "--ttl-sec" | "--ttl" => {
                if i + 1 >= rest.len() {
                    return Err(format!("Missing seconds value after '{}'", rest[i]));
                }
                ttl_sec = rest[i + 1]
                    .parse()
                    .map_err(|_| format!("Invalid --ttl-sec value '{}'", rest[i + 1]))?;
                i += 2;
            }
            other if other.starts_with("--ttl-sec=") || other.starts_with("--ttl=") => {
                let v = other
                    .strip_prefix("--ttl-sec=")
                    .or_else(|| other.strip_prefix("--ttl="))
                    .unwrap_or("");
                ttl_sec = v
                    .parse()
                    .map_err(|_| format!("Invalid --ttl-sec value '{v}'"))?;
                i += 1;
            }
            "--subject" => {
                if i + 1 >= rest.len() {
                    return Err("Missing principal value after '--subject'".to_string());
                }
                subject = Some(rest[i + 1].clone());
                i += 2;
            }
            other if other.starts_with("--subject=") => {
                subject = Some(other.trim_start_matches("--subject=").to_string());
                i += 1;
            }
            "--scope" => {
                if i + 1 >= rest.len() {
                    return Err("Missing scope value after '--scope'".to_string());
                }
                scope_override = Some(rest[i + 1].clone());
                i += 2;
            }
            other if other.starts_with("--scope=") => {
                scope_override = Some(other.trim_start_matches("--scope=").to_string());
                i += 1;
            }
            "--pretty" => {
                i += 1;
            }
            other if !other.starts_with('-') && tool_path.is_none() => {
                tool_path = Some(other.to_string());
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "Unknown option '{other}' for `omni fs approve`. Run `omni fs --help` for usage."
                ));
            }
            _ => {
                i += 1;
            }
        }
    }

    let raw_tool = tool_path.ok_or_else(|| {
        "Usage: omni fs approve <tool_path> [--args '<json>'] [--ttl-sec 120] [--subject <id>] [--url <url>]".to_string()
    })?;
    let tool_name = normalize_vfs_tool_name(&raw_tool);
    if tool_name.is_empty() {
        return Err(format!("Invalid tool path '{raw_tool}'"));
    }
    let parsed_args =
        JsonValue::parse(&raw_args).map_err(|e| format!("Invalid --args JSON: {e}"))?;
    if !parsed_args.is_object() {
        return Err(
            "Invalid --args JSON: expected a JSON object (e.g. '{\"amount\":50}')".to_string(),
        );
    }
    let scope_label = if let Some(s) = scope_override {
        s
    } else if let Some(ref g) = flags.group {
        format!("group-{g}")
    } else if let Some(ref s) = flags.service {
        s.clone()
    } else if flags.proxy {
        "omni-proxy".to_string()
    } else {
        "omni-fleet".to_string()
    };

    if let Some(ref url) = flags.url {
        // Validate the raw URL eagerly before rewriting so whitespace/CRLF/userinfo/SSRF
        // are rejected identically to `build_backend`.
        let (_, authority, raw_path) =
            validate_upstream_url_and_resolve(url, flags.allow_loopback)?;
        let scheme = if url.starts_with("https://") {
            "https"
        } else {
            "http"
        };
        let path_only = raw_path
            .split('?')
            .next()
            .unwrap_or("/")
            .trim_end_matches('/');
        let approve_url = if path_only.ends_with("/api/v1/vfs/approve")
            || path_only.ends_with("/api/vfs/approve")
        {
            format!("{scheme}://{authority}{path_only}")
        } else if path_only.is_empty() || path_only == "/mcp" || path_only.ends_with("/mcp") {
            // Strip `/mcp`, `/omni/mcp`, `/<service>/mcp`, `/groups/<slug>/mcp` to gateway origin.
            format!("{scheme}://{authority}/api/v1/vfs/approve")
        } else {
            format!("{scheme}://{authority}{path_only}/api/v1/vfs/approve")
        };
        validate_upstream_url_and_resolve(&approve_url, flags.allow_loopback)?;
        let bearer_ref = flags.bearer_env.as_ref().map(|e| {
            let t = e.trim();
            if t.starts_with('{') && t.ends_with('}') {
                t.to_string()
            } else {
                format!("{{env:{t}}}")
            }
        });
        let timeout_ms = std::env::var("OMNI_VFS_REMOTE_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(30_000);
        let session = HttpUpstreamSession::new(
            "vfs-approve",
            approve_url,
            bearer_ref,
            BTreeMap::new(),
            SessionMode::Stateless,
            PathBuf::new(),
            timeout_ms,
            flags.allow_loopback,
        )
        .with_stateless_auth(true);
        let mut req_payload = json!({
            "scope_label": scope_label,
            "tool_name": tool_name,
            "arguments": parsed_args,
            "ttl_sec": ttl_sec as i64,
        });
        if let Some(ref subj) = subject {
            req_payload.insert("subject", JsonValue::from(subj.as_str()));
        }
        let (status, resp_bytes) =
            session.post_raw_json(&req_payload.to_string_compact().into_bytes())?;
        let resp_text = String::from_utf8_lossy(&resp_bytes);
        if status != 200 {
            return Err(format!(
                "Remote approval endpoint returned HTTP {}: {}",
                status, resp_text
            ));
        }
        return JsonValue::parse(&resp_text)
            .map_err(|e| format!("Invalid JSON from remote approval endpoint: {e}"));
    }

    let signer = VfsApprovalSigner::from_env_strict().ok_or_else(|| {
        "Cannot issue VFS approval token: set OMNI_VFS_APPROVAL_SECRET or OMNI_AUTH_SECRET for local signing, or pass --url <gateway-url> to request approval via POST /api/v1/vfs/approve."
            .to_string()
    })?;
    let issued = signer.issue(
        &scope_label,
        tool_name,
        &parsed_args,
        subject.as_deref(),
        ttl_sec,
    )?;
    Ok(json!({
        "approval_token": issued.token.clone(),
        "token": issued.token,
        "scope": issued.scope_label,
        "tool_name": issued.tool_name,
        "args_sha256": issued.args_sha256,
        "subject": issued.subject,
        "expires_at": issued.expires_at as i64,
        "ttl_sec": ttl_sec as i64,
        "nonce": issued.nonce,
    }))
}

/// Dispatches `omni fs {tree, ls, cat, xattr, search, exec, approve, export, serve-webdav}`.
pub fn run_vfs_fs(args: &[String]) -> i32 {
    let action = args.first().map(|s| s.as_str()).unwrap_or("help");
    if matches!(action, "help" | "--help" | "-h") {
        println!(
            "Usage: omni fs <subcommand> [options]\n\n\
             Subcommands:\n\
               tree          [--group <slug> | --service <name> | --proxy | --url <url>] [--json]\n\
               ls            [path] [--group <slug> | --service <name> | --url <url>]\n\
               cat           <path> [--group <slug> | --service <name> | --url <url>]\n\
               xattr         <path> [attr_name] [--group <slug> | --service <name> | --url <url>]\n\
               search        <query> [--tools|--resources|--skills] [--semantic] [--limit N]\n\
               exec          <tool_path> [--args '<json>'] [--omni-project f1,f2] [--pretty] [--mutation-policy deny|approve|allow]\n\
               approve       <tool_path> [--args '<json>'] [--ttl-sec 120] [--subject <id>] [--url <url>]\n\
               export        <out_dir> [--group <slug> | --service <name> | --url <url>]\n\
               serve-webdav  [--port 0] [--mount <dir|drive>] [--no-exec] [--watch-catalog] [--watch-interval-ms <N>]"
        );
        return 0;
    }

    if action == "approve" {
        let pretty = args[1..].iter().any(|a| a == "--pretty");
        return match issue_vfs_approval_cli(&args[1..]) {
            Ok(out) => {
                if pretty {
                    println!("{}", out.to_string_pretty());
                } else {
                    println!("{}", out.to_string_compact());
                }
                0
            }
            Err(e) => {
                eprintln!("[!] {e}");
                1
            }
        };
    }

    let (flags, rest) = parse_common_flags(&args[1..]);
    let (backend, ctx_opt, http_opt) =
        match build_backend(&flags, VfsMutationPolicy::RequireApproval) {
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
            "serve-webdav" => {
                let (watch_catalog, watch_interval_ms, wd_rest) = parse_watch_flags(&rest)?;
                let (port, mount_target, enable_exec) = parse_webdav_flags(&wd_rest)?;
                let mut config = WebDavConfig::new(port);
                if !enable_exec {
                    config = config.with_exec_token(None);
                }
                let invalidator =
                    ctx_opt.map(|ctx| spawn_event_bus_invalidator(ctx, vfs.clone(), watch_catalog));
                let remote_watcher = if watch_catalog {
                    http_opt.map(|http| {
                        spawn_remote_catalog_watcher(
                            http,
                            vfs.clone(),
                            std::time::Duration::from_millis(watch_interval_ms),
                        )
                    })
                } else {
                    None
                };
                let handle = spawn_webdav_server(vfs.clone(), config).await?;
                global_vfs_metrics()
                    .mounts_active
                    .fetch_add(1, Ordering::Relaxed);
                print_webdav_mount_banner(
                    &handle.base_url(),
                    handle.exec_token(),
                    mount_target.as_deref(),
                    vfs.node_count(),
                );
                #[cfg(unix)]
                {
                    let mut sigterm =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                            .map_err(|e| format!("Failed installing SIGTERM handler: {e}"))?;
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = sigterm.recv() => {}
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = tokio::signal::ctrl_c().await;
                }
                handle.shutdown().await;
                vfs.clear_handles();
                if let Some(h) = remote_watcher {
                    h.abort();
                }
                if let Some(h) = invalidator {
                    h.abort();
                }
                global_vfs_metrics()
                    .mounts_active
                    .fetch_sub(1, Ordering::Relaxed);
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

/// Parses `serve-webdav`-specific flags (`--port <u16>`, `--mount <dir|drive>`, `--no-exec`).
pub fn parse_webdav_flags(rest: &[String]) -> Result<(u16, Option<String>, bool), String> {
    let mut port: u16 = 0;
    let mut mount_target: Option<String> = None;
    let mut enable_exec = true;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--port" => {
                if i + 1 >= rest.len() {
                    return Err("Missing port number after '--port'".to_string());
                }
                port = rest[i + 1]
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid --port value '{}'", rest[i + 1]))?;
                i += 2;
            }
            other if other.starts_with("--port=") => {
                let raw = other.strip_prefix("--port=").unwrap_or("");
                port = raw
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid --port value '{raw}'"))?;
                i += 1;
            }
            "--mount" => {
                if i + 1 >= rest.len() {
                    return Err("Missing target after '--mount'".to_string());
                }
                mount_target = Some(rest[i + 1].clone());
                i += 2;
            }
            other if other.starts_with("--mount=") => {
                let raw = other.strip_prefix("--mount=").unwrap_or("");
                if raw.is_empty() {
                    return Err("Missing target after '--mount='".to_string());
                }
                mount_target = Some(raw.to_string());
                i += 1;
            }
            "--no-exec" => {
                enable_exec = false;
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "Unknown option '{other}' for `omni fs serve-webdav`. Run `omni fs --help` for usage."
                ));
            }
            other if mount_target.is_none() => {
                mount_target = Some(other.to_string());
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    Ok((port, mount_target, enable_exec))
}

/// Parses `--watch-catalog` and `--watch-interval-ms <N>` flags shared by `omni mount`, `omni virtiofs`, and `omni fs serve-webdav`.
pub fn parse_watch_flags(rest: &[String]) -> Result<(bool, u64, Vec<String>), String> {
    let mut watch_catalog = false;
    let mut watch_interval_ms: u64 = 5_000;
    let mut remaining = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--watch-catalog" => {
                watch_catalog = true;
                i += 1;
            }
            "--watch-interval-ms" => {
                if i + 1 >= rest.len() {
                    return Err(
                        "Missing milliseconds value after '--watch-interval-ms'".to_string()
                    );
                }
                let parsed = rest[i + 1]
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --watch-interval-ms value '{}'", rest[i + 1]))?;
                if parsed == 0 {
                    return Err("Invalid --watch-interval-ms value '0': must be > 0".to_string());
                }
                watch_interval_ms = parsed.max(100);
                i += 2;
            }
            other if other.starts_with("--watch-interval-ms=") => {
                let raw = other.strip_prefix("--watch-interval-ms=").unwrap_or("");
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --watch-interval-ms value '{raw}'"))?;
                if parsed == 0 {
                    return Err("Invalid --watch-interval-ms value '0': must be > 0".to_string());
                }
                watch_interval_ms = parsed.max(100);
                i += 1;
            }
            _ => {
                remaining.push(rest[i].clone());
                i += 1;
            }
        }
    }
    Ok((watch_catalog, watch_interval_ms, remaining))
}

/// Dispatches `omni mount <mountpoint> [...]` (default policy: `require-approval`).
pub fn run_vfs_mount(args: &[String]) -> i32 {
    let (flags, rest_raw) = parse_common_flags(args);
    let (watch_catalog, watch_interval_ms, rest) = match parse_watch_flags(&rest_raw) {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!("[!] {e}");
            return 2;
        }
    };
    let mountpoint = match rest.iter().find(|a| !a.starts_with('-')) {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("Usage: omni mount <mountpoint> [--group <slug> | --service <name> | --proxy | --url <url>] [--mutation-policy deny|approve|allow] [--allow-other] [--watch-catalog] [--watch-interval-ms <N>]");
            return 2;
        }
    };
    let allow_other = rest.iter().any(|a| a == "--allow-other");
    let (backend, ctx_opt, http_opt) =
        match build_backend(&flags, VfsMutationPolicy::RequireApproval) {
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
            let invalidator =
                ctx_opt.map(|ctx| spawn_event_bus_invalidator(ctx, vfs.clone(), watch_catalog));
            let remote_watcher = if watch_catalog {
                http_opt.map(|http| {
                    spawn_remote_catalog_watcher(
                        http,
                        vfs.clone(),
                        std::time::Duration::from_millis(watch_interval_ms),
                    )
                })
            } else {
                None
            };
            global_vfs_metrics()
                .mounts_active
                .fetch_add(1, Ordering::Relaxed);
            let mut opts = omni_fusefs::FuseMountOptions::new(mountpoint);
            opts.allow_other = allow_other;
            let result = omni_fusefs::mount_and_serve(vfs, opts).await;
            if let Some(h) = remote_watcher {
                h.abort();
            }
            if let Some(h) = invalidator {
                h.abort();
            }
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
        let _ = (
            mountpoint,
            allow_other,
            watch_catalog,
            watch_interval_ms,
            backend,
            ctx_opt,
            http_opt,
            helper,
            spawn_event_bus_invalidator,
            spawn_remote_catalog_watcher,
        );
        eprintln!("[!] `omni mount` requires building with `--features vfs-fuse` (Linux only). Use `omni fs` on Windows/macOS.");
        1
    }
}

/// Dispatches `omni virtiofs <socket_path> [...]` (default policy: `deny`).
pub fn run_vfs_virtiofs(args: &[String]) -> i32 {
    let (flags, rest_raw) = parse_common_flags(args);
    let (watch_catalog, watch_interval_ms, rest) = match parse_watch_flags(&rest_raw) {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!("[!] {e}");
            return 2;
        }
    };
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
            eprintln!("Usage: omni virtiofs <socket_path> [--tag <tag>] [--group <slug> | --service <name> | --proxy | --url <url>] [--mutation-policy deny|approve|allow] [--watch-catalog] [--watch-interval-ms <N>]");
            return 2;
        }
    };
    let (backend, ctx_opt, http_opt) = match build_backend(&flags, VfsMutationPolicy::Deny) {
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
            let max_open_handles = std::env::var("OMNI_VFS_MAX_OPEN_HANDLES")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(1024);
            let max_snapshot_bytes = std::env::var("OMNI_VFS_MAX_SNAPSHOT_BYTES")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(64 * 1024 * 1024);
            let limits = OpenLimits {
                handles: max_open_handles,
                snapshot_bytes: max_snapshot_bytes,
            };
            let vfs = Vfs::mount(vec![backend], &helper, Some(limits)).await?;
            let invalidator =
                ctx_opt.map(|ctx| spawn_event_bus_invalidator(ctx, vfs.clone(), watch_catalog));
            let remote_watcher = if watch_catalog {
                http_opt.map(|http| {
                    spawn_remote_catalog_watcher(
                        http,
                        vfs.clone(),
                        std::time::Duration::from_millis(watch_interval_ms),
                    )
                })
            } else {
                None
            };
            global_vfs_metrics()
                .mounts_active
                .fetch_add(1, Ordering::Relaxed);
            let result = omni_virtiofs::serve_vhost_user(vfs, opts).await;
            if let Some(h) = remote_watcher {
                h.abort();
            }
            if let Some(h) = invalidator {
                h.abort();
            }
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
        let _ = (
            socket_path,
            tag,
            watch_catalog,
            watch_interval_ms,
            backend,
            ctx_opt,
            http_opt,
            helper,
            spawn_event_bus_invalidator,
            spawn_remote_catalog_watcher,
        );
        let _ = OpenLimits {
            handles: 0,
            snapshot_bytes: 0,
        };
        eprintln!("[!] `omni virtiofs` requires building with `--features vfs-virtiofs` (Linux only). Use `omni fs` on Windows/macOS.");
        1
    }
}
