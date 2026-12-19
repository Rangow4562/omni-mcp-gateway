//! Control Plane REST Management API (`/api/...`, `/healthz`, `/readyz`, `/metrics`).

use super::auth::{AuthPrincipal, AuthRole};
use super::http_codec::{get_header, percent_decode};
use super::{OAuthPendingFlow, ProductionGatewayContext};
use crate::data_plane::{FaultInjectionConfig, PIIRedactor, SandboxLimits};
use crate::json::JsonValue;
use crate::logging::now_epoch_secs;
use crate::models::{
    generate_ulid, ProtocolType, ServerRecord, SessionMode, ToolRecord, ToolStatus,
    UpstreamTransportConfig,
};
use crate::upstream::{OAuthTokenRecord, UpstreamOAuthTokenStore};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::Ordering;

pub(crate) fn parse_query_params(query: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(q) = query else {
        return map;
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(&v.replace('+', " ")));
        } else {
            map.insert(percent_decode(pair), String::new());
        }
    }
    map
}

fn is_secret_env_key(key: &str) -> bool {
    let u = key.to_ascii_uppercase();
    u.contains("KEY")
        || u.contains("TOKEN")
        || u.contains("SECRET")
        || u.contains("PASSWORD")
        || u.contains("PASS")
        || u.contains("AUTH")
        || u.contains("CREDENTIAL")
}

fn looks_like_plaintext_secret(val: &str) -> bool {
    let t = val.trim();
    t.starts_with("sk-")
        || t.starts_with("ghp_")
        || t.starts_with("gho_")
        || t.starts_with("npm_")
        || t.starts_with("AKIA")
        || t.to_ascii_lowercase().starts_with("bearer ")
}

fn validate_url_static_ssrf(url: &str, allow_loopback: bool) -> Result<(), String> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| format!("Invalid URL scheme '{}': must be http:// or https://", url))?;
    let authority = rest.split('/').next().unwrap_or("");
    let host = match authority.rsplit_once(':') {
        Some((h, _)) if !h.contains(']') || authority.starts_with('[') => {
            h.trim_matches(&['[', ']'][..])
        }
        _ => authority.trim_matches(&['[', ']'][..]),
    };
    if host.is_empty() {
        return Err(format!("Empty host in URL '{}'", url));
    }
    let host_lc = host.to_ascii_lowercase();
    if !allow_loopback && (host_lc == "localhost" || host_lc.ends_with(".localhost")) {
        return Err("SSRF Guard: loopback hostname is forbidden".to_string());
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                if v4 == std::net::Ipv4Addr::new(169, 254, 169, 254) || v4.is_link_local() {
                    return Err(
                        "SSRF Guard: cloud metadata / link-local IP is forbidden".to_string()
                    );
                }
                if v4.is_private() || v4.is_unspecified() {
                    return Err(format!("SSRF Guard: private IP '{}' is forbidden", v4));
                }
                if v4.is_loopback() && !allow_loopback {
                    return Err("SSRF Guard: loopback IP is forbidden".to_string());
                }
            }
            std::net::IpAddr::V6(v6) => {
                if v6.is_loopback() && !allow_loopback {
                    return Err("SSRF Guard: IPv6 loopback is forbidden".to_string());
                }
                if v6.is_unspecified()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                {
                    return Err(format!(
                        "SSRF Guard: private/link-local IPv6 '{}' is forbidden",
                        v6
                    ));
                }
            }
        }
    }
    Ok(())
}

pub(crate) type HttpReplyTuple = (u16, String, Vec<(String, String)>, Vec<u8>);

impl ProductionGatewayContext {
    /// Validates an outbound file download request (extension enabled, `OMNI_FILE_DOWNLOAD_ALLOWED_ORIGINS`,
    /// expiring HMAC token or Bearer auth, and blob metadata lookup). Used by both the streaming
    /// chunked listener in `listener.rs` and the buffered fallback in `rest_api.rs`.
    pub(crate) fn authorize_file_download(
        &self,
        raw_path_and_query: &str,
        headers: &HashMap<String, String>,
    ) -> Result<crate::models::FileBlobRecord, HttpReplyTuple> {
        if !self.config.enable_file_uploads_extension {
            return Err(self.json_response(
                404,
                json!({"error": "File uploads extension (OMNI_ENABLE_FILE_UPLOADS_EXTENSION) is disabled"}),
            ));
        }
        if !self.config.file_download_allowed_origins.is_empty() {
            if let Some(origin) = headers
                .get("origin")
                .map(|s| s.trim().trim_end_matches('/'))
                .filter(|s| !s.is_empty())
            {
                let allowed = self
                    .config
                    .file_download_allowed_origins
                    .iter()
                    .any(|o| o == "*" || o.trim_end_matches('/').eq_ignore_ascii_case(origin));
                if !allowed {
                    return Err(self.json_response(
                        403,
                        json!({"error": format!("Origin '{}' is not in OMNI_FILE_DOWNLOAD_ALLOWED_ORIGINS", origin)}),
                    ));
                }
            }
        }
        let (path_only, query) = match raw_path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (raw_path_and_query, None),
        };
        let stripped = path_only
            .strip_prefix("/api/v1/files/download/")
            .or_else(|| path_only.strip_prefix("/api/files/download/"))
            .unwrap_or("")
            .trim();
        let file_id = percent_decode(stripped);
        if file_id.is_empty() {
            return Err(self.json_response(400, json!({"error": "Missing file_id"})));
        }
        let qparams = parse_query_params(query);
        let token_ok = qparams
            .get("token")
            .map(|t| crate::storage::FileBlobStore::verify_token("download", &file_id, t))
            .unwrap_or(false);
        if !token_ok && self.authenticate(headers).is_err() {
            return Err(self.json_response(
                401,
                json!({"error": "Invalid, expired, or missing download token"}),
            ));
        }
        self.file_store.get_metadata(&file_id).ok_or_else(|| {
            self.json_response(
                404,
                json!({"error": format!("File '{}' not found or expired", file_id)}),
            )
        })
    }

    pub(crate) fn handle_get(
        &self,
        path: &str,
        query: Option<&str>,
        headers: &HashMap<String, String>,
    ) -> (u16, String, Vec<(String, String)>, Vec<u8>) {
        match path {
            "/healthz" => self.json_response(
                200,
                json!({
                    "status": "healthy",
                    "timestamp": now_epoch_secs(),
                    "platform": "omni-mcp",
                    "runtime": "rust"
                }),
            ),
            "/readyz" => {
                let server_count = self.cache.server_count();
                self.json_response(
                    200,
                    json!({
                        "status": "ready",
                        "cache_servers": server_count as i64,
                        "db_connected": true,
                        "runtime": "rust",
                        "timestamp": now_epoch_secs()
                    }),
                )
            }
            "/metrics" => {
                let uptime = (now_epoch_secs() - self.metrics.start_time).max(0.0);
                let servers = self.cache.list_servers();
                let total_servers = servers.len();
                let total_tools: usize = servers.iter().map(|s| s.tools.len()).sum();
                let (cache_hits, cache_misses) = self.gateway.semantic_cache.stats();
                let open_circuits = self.gateway.circuit_breaker.open_circuits_count();
                let (p50_us, p95_us, p99_us) =
                    self.gateway.translator.mesh_client.latency_percentiles_us();

                let metrics_payload = format!(
                    "# HELP omni_uptime_seconds Total runtime in seconds\n\
                     # TYPE omni_uptime_seconds gauge\n\
                     omni_uptime_seconds {:.2}\n\
                     # HELP omni_requests_total Total HTTP requests received\n\
                     # TYPE omni_requests_total counter\n\
                     omni_requests_total {}\n\
                     # HELP omni_errors_total Total errors encountered\n\
                     # TYPE omni_errors_total counter\n\
                     omni_errors_total {}\n\
                     # HELP omni_rate_limit_hits_total Rate limit throttle count\n\
                     # TYPE omni_rate_limit_hits_total counter\n\
                     omni_rate_limit_hits_total {}\n\
                     # HELP omni_servers_total Active virtual MCP servers\n\
                     # TYPE omni_servers_total gauge\n\
                     omni_servers_total {}\n\
                     # HELP omni_tools_total Registered tools across all servers\n\
                     # TYPE omni_tools_total gauge\n\
                     omni_tools_total {}\n\
                     # HELP omni_semantic_cache_hits_total Semantic response cache hits\n\
                     # TYPE omni_semantic_cache_hits_total counter\n\
                     omni_semantic_cache_hits_total {}\n\
                     # HELP omni_semantic_cache_misses_total Semantic response cache misses\n\
                     # TYPE omni_semantic_cache_misses_total counter\n\
                     omni_semantic_cache_misses_total {}\n\
                     # HELP omni_circuit_breaker_open_total Downstream services with open circuit breakers\n\
                     # TYPE omni_circuit_breaker_open_total gauge\n\
                     omni_circuit_breaker_open_total {}\n\
                     # HELP omni_downstream_latency_p50_microseconds Downstream p50 latency in microseconds\n\
                     # TYPE omni_downstream_latency_p50_microseconds gauge\n\
                     omni_downstream_latency_p50_microseconds {}\n\
                     # HELP omni_downstream_latency_p95_microseconds Downstream p95 latency in microseconds\n\
                     # TYPE omni_downstream_latency_p95_microseconds gauge\n\
                     omni_downstream_latency_p95_microseconds {}\n\
                     # HELP omni_downstream_latency_p99_microseconds Downstream p99 latency in microseconds\n\
                     # TYPE omni_downstream_latency_p99_microseconds gauge\n\
                     omni_downstream_latency_p99_microseconds {}\n",
                    uptime,
                    self.metrics.requests_total.load(Ordering::Relaxed),
                    self.metrics.errors_total.load(Ordering::Relaxed),
                    self.metrics.rate_limit_hits_total.load(Ordering::Relaxed),
                    total_servers,
                    total_tools,
                    cache_hits,
                    cache_misses,
                    open_circuits,
                    p50_us,
                    p95_us,
                    p99_us,
                );
                let vfs_metrics = {
                    #[cfg(feature = "vfs")]
                    {
                        crate::extension::vfs_bridge::global_vfs_metrics().prometheus_lines()
                    }
                    #[cfg(not(feature = "vfs"))]
                    {
                        String::from(
                            "# HELP omni_vfs_mounts_active Active VFS mounts\n\
                             # TYPE omni_vfs_mounts_active gauge\n\
                             omni_vfs_mounts_active 0\n",
                        )
                    }
                };
                let full_metrics = format!(
                    "{}{}{}{}",
                    metrics_payload,
                    self.task_manager.prometheus_lines(),
                    crate::telemetry::global_token_savings().to_prometheus_text(),
                    vfs_metrics,
                );
                (
                    200,
                    "text/plain; version=0.0.4; charset=utf-8".to_string(),
                    Vec::new(),
                    full_metrics.into_bytes(),
                )
            }
            "/api/telemetry/token-savings" | "/api/v1/telemetry/token-savings" => {
                match self.authenticate(headers) {
                    Ok(p) if p.role.can_satisfy(crate::server::auth::AuthRole::Operator) => {}
                    Ok(_) => {
                        return self.forbidden_response(
                            "/api/v1/telemetry/token-savings",
                            crate::server::auth::AuthRole::Operator,
                        );
                    }
                    Err(_) => {
                        return self.unauthorized_response("/api/v1/telemetry/token-savings");
                    }
                }
                self.json_response(200, crate::telemetry::global_token_savings().snapshot_json())
            }
            "/api/skills/sources" => {
                let sources: Vec<JsonValue> = self
                    .skill_sync_sources
                    .list()
                    .iter()
                    .map(|s| s.to_json())
                    .collect();
                self.json_response(200, json!({"sources": JsonValue::Array(sources)}))
            }
            "/api/wasm-hooks" => {
                #[cfg(not(feature = "sandbox-wasm"))]
                {
                    self.json_response(
                        501,
                        json!({"error": "Wasm policy hooks require the 'sandbox-wasm' Cargo feature"}),
                    )
                }
                #[cfg(feature = "sandbox-wasm")]
                {
                    let hooks: Vec<JsonValue> = self
                        .registry
                        .wasm_hooks
                        .list()
                        .iter()
                        .map(|h| h.to_json())
                        .collect();
                    self.json_response(200, json!({"hooks": JsonValue::Array(hooks)}))
                }
            }
            "/api/skills" => {
                let qparams = parse_query_params(query);
                let scope = crate::control_plane::SkillAccessScope {
                    group_slug: qparams.get("group").cloned().filter(|s| !s.is_empty()),
                    server_scope: qparams.get("server").cloned().filter(|s| !s.is_empty()),
                };
                let skills: Vec<JsonValue> = self
                    .skills
                    .list_skills(&scope)
                    .iter()
                    .map(|s| s.to_json())
                    .collect();
                self.json_response(
                    200,
                    json!({
                        "skills": JsonValue::Array(skills),
                        "max_files": crate::models::SKILL_MAX_FILES as i64,
                        "max_total_bytes": crate::models::SKILL_MAX_TOTAL_BYTES as i64,
                    }),
                )
            }
            _ if path.starts_with("/api/skills/") => {
                let slug = percent_decode(path.strip_prefix("/api/skills/").unwrap_or("").trim());
                let scope = crate::control_plane::SkillAccessScope::default();
                match self.skills.get_skill(&slug, &scope) {
                    Some(sk) => self.json_response(200, sk.to_json()),
                    None => self.json_response(404, json!({"error": format!("Skill '{}' not found", slug)})),
                }
            }
            "/api/tasks" => {
                let tasks: Vec<JsonValue> = self
                    .task_manager
                    .list_tasks()
                    .iter()
                    .map(|t| t.to_json())
                    .collect();
                self.json_response(200, json!({"tasks": JsonValue::Array(tasks)}))
            }
            _ if path.starts_with("/api/files/download/") => {
                let raw_path = match query {
                    Some(q) if !q.is_empty() => format!("{}?{}", path, q),
                    _ => path.to_string(),
                };
                match self.authorize_file_download(&raw_path, headers) {
                    Ok(meta) => match self.file_store.read_all(&meta.file_id) {
                        Ok((meta, bytes)) => {
                            let safe_name =
                                crate::extension::file_uploads::sanitize_content_disposition_filename(
                                    &meta.filename,
                                );
                            (
                                200,
                                meta.mime_type,
                                vec![
                                    (
                                        "Content-Disposition".to_string(),
                                        format!("attachment; filename=\"{}\"", safe_name),
                                    ),
                                    ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
                                    ("X-Omni-File-Id".to_string(), meta.file_id),
                                    ("X-Omni-File-Sha256".to_string(), meta.sha256),
                                ],
                                bytes,
                            )
                        }
                        Err(e) => self.json_response(404, json!({"error": e})),
                    },
                    Err(err_resp) => err_resp,
                }
            }
            "/api/stats" => {
                let servers = self.registry.list_servers(None);
                let total_tools: usize = servers.iter().map(|s| s.tools.len()).sum();
                let enabled_tools: usize = servers.iter().map(|s| s.enabled_tools_count()).sum();
                let (hits, misses) = self.gateway.semantic_cache.stats();
                let (p50_us, _p95_us, p99_us) =
                    self.gateway.translator.mesh_client.latency_percentiles_us();

                self.json_response(
                    200,
                    json!({
                        "total_servers": servers.len() as i64,
                        "total_tools": total_tools as i64,
                        "enabled_tools": enabled_tools as i64,
                        "disabled_tools": (total_tools.saturating_sub(enabled_tools)) as i64,
                        "platform": "omni-mcp",
                        "runtime": "rust",
                        "version": env!("CARGO_PKG_VERSION"),
                        "cache_hits": hits as i64,
                        "cache_misses": misses as i64,
                        "latency_p50_us": p50_us as i64,
                        "latency_p99_us": p99_us as i64,
                    }),
                )
            }
            "/api/servers" => {
                let servers = self.registry.list_servers(None);
                let mut out = Vec::with_capacity(servers.len());
                for s in servers {
                    out.push(json!({
                        "name": s.name.clone(),
                        "displayName": s.display_name.clone(),
                        "description": s.description.clone(),
                        "owningTeam": s.owning_team.clone(),
                        "protocol": s.protocol.as_str(),
                        "status": s.status.as_str(),
                        "version": s.version as i64,
                        "toolsCount": s.tools.len() as i64,
                        "enabledToolsCount": s.enabled_tools_count() as i64,
                    }));
                }
                self.json_response(200, json!({"servers": JsonValue::Array(out)}))
            }
            "/api/diffs" => {
                let diffs = self.registry.list_pending_diffs(None);
                let mut out = Vec::with_capacity(diffs.len());
                for d in diffs {
                    let changes: Vec<JsonValue> = d
                        .changes_summary
                        .iter()
                        .map(|c| JsonValue::from(c.as_str()))
                        .collect();
                    out.push(json!({
                        "diffId": d.diff_id.clone(),
                        "serverName": d.server_name.clone(),
                        "toolName": d.tool_name.clone(),
                        "prevVersion": d.previous_version as i64,
                        "proposedVersion": d.proposed_version as i64,
                        "changes": JsonValue::Array(changes),
                        "proposedBy": d.proposed_by.clone(),
                        "createdAt": d.created_at,
                        "beforeState": d.before_state.clone(),
                        "afterState": d.after_state.clone(),
                    }));
                }
                self.json_response(200, json!({"diffs": JsonValue::Array(out)}))
            }
            _ if (path.starts_with("/api/servers/external/")
                || path.starts_with("/api/v1/servers/external/"))
                && path.ends_with("/inspect") =>
            {
                let name_part = path
                    .strip_prefix("/api/servers/external/")
                    .or_else(|| path.strip_prefix("/api/v1/servers/external/"))
                    .unwrap();
                let raw_name = name_part.strip_suffix("/inspect").unwrap_or(name_part).trim();
                let raw_name = percent_decode(raw_name);
                let server_name = if raw_name.starts_with("external-mcp:")
                    || self.registry.get_server(&raw_name).is_some()
                {
                    raw_name
                } else {
                    format!("external-mcp:{}", raw_name)
                };

                let server = match self.registry.get_server(&server_name) {
                    Some(s) => s,
                    None => {
                        return self.json_response(
                            404,
                            json!({"error": format!("Server '{}' not found", server_name)}),
                        )
                    }
                };

                match self.upstream_manager.inspect(&server) {
                    Ok(inspection) => self.json_response(200, inspection),
                    Err(e) => self.json_response(500, json!({"error": e})),
                }
            }
            _ if path.starts_with("/api/servers/") => {
                let raw_name = path.trim_start_matches("/api/servers/").trim();
                let server_name = percent_decode(raw_name);
                let server = self.registry.get_server(&server_name).or_else(|| {
                    if !server_name.starts_with("external-mcp:") {
                        self.registry.get_server(&format!("external-mcp:{}", server_name))
                    } else {
                        None
                    }
                });
                let server = match server {
                    Some(s) => s,
                    None => {
                        return self.json_response(
                            404,
                            json!({"error": format!("Server '{}' not found", server_name)}),
                        )
                    }
                };
                let mut tools_out = JsonValue::object();
                for (t_name, t) in &server.tools {
                    tools_out.insert(
                        t_name.clone(),
                        json!({
                            "name": t.name.clone(),
                            "description": t.description.clone(),
                            "inputSchema": t.input_schema.clone(),
                            "status": t.status.as_str(),
                            "version": t.version as i64,
                            "protocol": t.protocol.as_str(),
                            "downstreamEndpoint": t.downstream_endpoint.clone(),
                        }),
                    );
                }
                let history_out: Vec<JsonValue> =
                    server.history.iter().map(|h| h.to_json()).collect();
                self.json_response(
                    200,
                    json!({
                        "name": server.name.clone(),
                        "displayName": server.display_name.clone(),
                        "description": server.description.clone(),
                        "owningTeam": server.owning_team.clone(),
                        "protocol": server.protocol.as_str(),
                        "status": server.status.as_str(),
                        "version": server.version as i64,
                        "tools": tools_out,
                        "history": JsonValue::Array(history_out),
                    }),
                )
            }
            "/.well-known/oauth-authorization-server" => self.handle_oauth_as_metadata(),
            "/oauth/authorize" => {
                #[cfg(feature = "builtin-oauth-as")]
                {
                    self.handle_oauth_as_authorize(query.unwrap_or(""))
                }
                #[cfg(not(feature = "builtin-oauth-as"))]
                {
                    self.json_response(
                        501,
                        json!({"error": "Built-in OAuth 2.1 Authorization Server is not compiled; rebuild with --features builtin-oauth-as or configure an external IdP via OMNI_OAUTH_AUTHORIZATION_SERVERS"}),
                    )
                }
            }
            _ if path == "/.well-known/oauth-protected-resource"
                || path.starts_with("/.well-known/oauth-protected-resource/") =>
            {
                let base = self.config.public_base_url.trim_end_matches('/');
                let suffix = path
                    .strip_prefix("/.well-known/oauth-protected-resource")
                    .unwrap_or("");
                let resource_url = if suffix.is_empty() || suffix == "/" {
                    base.to_string()
                } else {
                    format!("{}{}", base, suffix)
                };
                let auth_servers: Vec<JsonValue> =
                    if self.config.oauth_authorization_servers.is_empty() {
                        vec![JsonValue::from(format!("{}/oauth", base))]
                    } else {
                        self.config
                            .oauth_authorization_servers
                            .iter()
                            .map(|s| JsonValue::from(s.as_str()))
                            .collect()
                    };
                self.json_response(
                    200,
                    json!({
                        "resource": resource_url,
                        "authorization_servers": JsonValue::Array(auth_servers),
                        "scopes_supported": ["agent", "operator", "approver", "admin"],
                        "bearer_methods_supported": ["header"],
                        "client_id_metadata_document_supported": true,
                        "resource_documentation": "https://github.com/Rangow4562/omni-mcp-gateway"
                    }),
                )
            }
            "/api/events" | "/api/v1/events" => {
                let (cache_hits, cache_misses) = self.gateway.semantic_cache.stats();
                let open_circuits = self.gateway.circuit_breaker.open_circuits_count();
                let servers = self.registry.list_servers(None);
                let groups = self.registry.list_tool_groups();
                let payload = json!({
                    "type": "gateway.snapshot",
                    "timestamp": crate::logging::now_epoch_secs(),
                    "stats": {
                        "cache_hits": cache_hits as i64,
                        "cache_misses": cache_misses as i64,
                        "open_circuits": open_circuits as i64
                    },
                    "servers_count": servers.len() as i64,
                    "groups_count": groups.len() as i64,
                    "audit_head": self.audit_store.get_head_hash()
                });
                let sse_body = format!(
                    "event: gateway.snapshot\ndata: {}\n\n",
                    payload.to_string_compact()
                );
                (
                    200,
                    "text/event-stream; charset=utf-8".to_string(),
                    vec![
                        ("Cache-Control".to_string(), "no-cache".to_string()),
                        ("X-Accel-Buffering".to_string(), "no".to_string()),
                    ],
                    sse_body.into_bytes(),
                )
            }
            "/openapi.json" | "/api/openapi.json" => self.json_response(
                200,
                json!({
                    "openapi": "3.1.0",
                    "info": {
                        "title": "Omni MCP Gateway API",
                        "version": env!("CARGO_PKG_VERSION"),
                        "description": "Governed enterprise MCP 2026-07-28 proxy, OAuth 2.1 / EMA engine, MCP Apps, streaming files, and Code Mode sandbox runtime"
                    },
                    "paths": {
                        "/omni/mcp": {
                            "get": {
                                "summary": "Streamable HTTP MCP server capabilities discovery",
                                "responses": {"200": {"description": "Server capabilities"}}
                            },
                            "post": {
                                "summary": "Streamable HTTP JSON-RPC 2.0 MCP interface",
                                "responses": {"200": {"description": "MCP response"}}
                            }
                        },
                        "/groups/{slug}/mcp": {
                            "get": {
                                "summary": "Tool-group scoped MCP capabilities discovery",
                                "responses": {"200": {"description": "Group MCP capabilities"}}
                            },
                            "post": {
                                "summary": "Tool-group scoped Streamable HTTP JSON-RPC 2.0 MCP endpoint",
                                "responses": {"200": {"description": "Scoped MCP response"}}
                            }
                        },
                        "/.well-known/oauth-protected-resource": {
                            "get": {
                                "summary": "RFC 9728 OAuth 2.0 Protected Resource Metadata (root and path-scoped)",
                                "responses": {"200": {"description": "Protected resource metadata"}}
                            }
                        },
                        "/.well-known/oauth-authorization-server": {
                            "get": {
                                "summary": "RFC 8414 OAuth 2.1 Authorization Server Metadata",
                                "responses": {"200": {"description": "Authorization server metadata"}}
                            }
                        },
                        "/oauth/authorize": {
                            "get": {
                                "summary": "OAuth 2.1 Authorization Endpoint (PKCE S256 + CIMD + RFC 9207 iss, requires builtin-oauth-as)",
                                "responses": {"302": {"description": "Redirect with authorization code and iss"}}
                            }
                        },
                        "/oauth/token": {
                            "post": {
                                "summary": "OAuth 2.1 Token Endpoint (RFC 7523 EMA/ID-JAG jwt-bearer + optional authorization_code/refresh_token)",
                                "responses": {"200": {"description": "Issued Bearer access token"}}
                            }
                        },
                        "/oauth/register": {
                            "post": {
                                "summary": "OAuth 2.1 Dynamic Client Registration (requires builtin-oauth-as + OMNI_OAUTH_AS_ALLOW_DCR=true)",
                                "responses": {"201": {"description": "Registered client credentials"}}
                            }
                        },
                        "/api/v1/vfs/tree": {
                            "get": {
                                "summary": "Inspect the read-only MCP virtual filesystem tree (`tools/`, `resources/`, `skills/`, `search`), optionally scoped by `?group=<slug>` or `?service=<name>`",
                                "responses": {"200": {"description": "VFS tree snapshot"}}
                            }
                        },
                        "/api/v1/vfs/approve": {
                            "post": {
                                "summary": "Issue a single-use HMAC-SHA256 signed VFS mutation approval token bound to scope, tool, canonical args digest, and optional principal (Approver role)",
                                "responses": {"200": {"description": "Signed VFS mutation approval token"}}
                            }
                        },
                        "/healthz": {
                            "get": {
                                "summary": "Kubernetes liveness probe",
                                "responses": {"200": {"description": "Gateway alive"}}
                            }
                        },
                        "/readyz": {
                            "get": {
                                "summary": "Kubernetes readiness probe",
                                "responses": {"200": {"description": "Gateway ready"}}
                            }
                        },
                        "/metrics": {
                            "get": {
                                "summary": "Prometheus metrics exposition including token savings ROI counters",
                                "responses": {"200": {"description": "Prometheus text exposition"}}
                            }
                        },
                        "/api/v1/servers": {
                            "get": {
                                "summary": "List registered MCP services",
                                "responses": {"200": {"description": "List of active microservices"}}
                            }
                        },
                        "/api/v1/stats": {
                            "get": {
                                "summary": "Operational metrics and circuit status",
                                "responses": {"200": {"description": "System telemetry"}}
                            }
                        },
                        "/api/v1/events": {
                            "get": {
                                "summary": "Server-Sent Events live gateway telemetry stream",
                                "responses": {"200": {"description": "SSE stream"}}
                            }
                        },
                        "/api/v1/codemode/eval": {
                            "post": {
                                "summary": "Execute sandboxed Code Mode workflow",
                                "responses": {"200": {"description": "Execution result"}}
                            }
                        },
                        "/api/v1/skills": {
                            "get": {
                                "summary": "List curated and auto-synthesized SEP-2640 skills",
                                "responses": {"200": {"description": "Skills catalog"}}
                            },
                            "post": {
                                "summary": "Publish or update a SEP-2640 skill bundle",
                                "responses": {"200": {"description": "Saved skill manifest"}}
                            }
                        },
                        "/api/v1/skills/sources": {
                            "get": {
                                "summary": "List automated Git and OCI v1.1 skill sync sources",
                                "responses": {"200": {"description": "Configured skill sync sources"}}
                            },
                            "post": {
                                "summary": "Register or update a Git or OCI v1.1 skill sync source",
                                "responses": {"200": {"description": "Saved skill sync source"}}
                            }
                        },
                        "/api/v1/skills/sources/{id}": {
                            "delete": {
                                "summary": "Delete a Git or OCI v1.1 skill sync source",
                                "responses": {"200": {"description": "Deletion confirmation"}}
                            }
                        },
                        "/api/v1/skills/sources/{id}/sync": {
                            "post": {
                                "summary": "Trigger immediate Git or OCI v1.1 skill source synchronization",
                                "responses": {"200": {"description": "Skill synchronization outcome"}}
                            }
                        },
                        "/api/v1/plugin/manifest": {
                            "get": {
                                "summary": "Generate Standard or Enterprise coding-agent plugin manifest and CLI commands",
                                "responses": {"200": {"description": "Agent plugin manifest and policy"}}
                            }
                        },
                        "/api/v1/tasks": {
                            "get": {
                                "summary": "List durable MCP Tasks GA executions",
                                "responses": {"200": {"description": "Active and recent MCP tasks"}}
                            }
                        },
                        "/api/v1/files/upload/{upload_id}": {
                            "put": {
                                "summary": "Upload binary file blob with signed HMAC token",
                                "responses": {"200": {"description": "Stored file metadata"}}
                            }
                        },
                        "/api/v1/files/download/{file_id}": {
                            "get": {
                                "summary": "Stream outbound file blob in 256 KiB chunks with signed expiring token",
                                "responses": {"200": {"description": "Binary attachment stream"}}
                            }
                        },
                        "/api/v1/oauth/authorize/{server}": {
                            "get": {
                                "summary": "Start PKCE S256 upstream OAuth authorization flow with RFC 9207 issuer binding",
                                "responses": {"200": {"description": "Authorization URL and state"}}
                            }
                        },
                        "/api/v1/oauth/callback": {
                            "get": {
                                "summary": "Complete upstream OAuth PKCE callback with RFC 9207 iss verification",
                                "responses": {"200": {"description": "Sealed OAuth token status"}}
                            }
                        },
                        "/api/v1/wasm-tools": {
                            "get": {
                                "summary": "List registered WebAssembly sandbox tools",
                                "responses": {"200": {"description": "Wasm tools catalog"}}
                            },
                            "post": {
                                "summary": "Register a new WebAssembly ABI v2 tool",
                                "responses": {"200": {"description": "Registered Wasm tool"}}
                            }
                        },
                        "/api/v1/wasm-hooks": {
                            "get": {
                                "summary": "List registered WebAssembly ABI v3 data-plane policy/middleware hooks",
                                "responses": {"200": {"description": "Registered Wasm policy hooks"}}
                            },
                            "post": {
                                "summary": "Register or update a WebAssembly ABI v3 PreToolCall/PostToolResult policy hook",
                                "responses": {"200": {"description": "Saved Wasm policy hook"}}
                            }
                        },
                        "/api/v1/wasm-hooks/{id}": {
                            "delete": {
                                "summary": "Delete a WebAssembly ABI v3 policy hook",
                                "responses": {"200": {"description": "Deletion confirmation"}}
                            }
                        },
                        "/api/v1/telemetry/token-savings": {
                            "get": {
                                "summary": "Per-surface, per-group, per-skill, and per-task context/token savings ROI telemetry",
                                "responses": {"200": {"description": "Token savings ROI snapshot"}}
                            }
                        },
                        "/api/v1/audit": {
                            "get": {
                                "summary": "Retrieve SHA-256 Merkle audit log records",
                                "responses": {"200": {"description": "Merkle audit chain records"}}
                            }
                        }
                    }
                }),
            ),
            "/sse" | "/omni/sse" => {
                #[cfg(not(feature = "legacy-sse"))]
                {
                    (
                        410,
                        "application/json".to_string(),
                        vec![
                            ("Sunset".to_string(), "2026-07-28".to_string()),
                            ("Deprecation".to_string(), "true".to_string()),
                        ],
                        json!({
                            "error": "Gone: HTTP+SSE transport has been deprecated and removed in MCP 2026-07-28. Use Streamable HTTP on /omni/mcp or enable the 'legacy-sse' cargo feature."
                        })
                        .to_string_compact()
                        .into_bytes(),
                    )
                }
                #[cfg(feature = "legacy-sse")]
                {
                    let sse_body = "event: endpoint\ndata: /omni/mcp\n\nevent: status\ndata: {\"status\":\"connected\",\"version\":\"5.0.0\",\"runtime\":\"rust\"}\n\n";
                    (
                        200,
                        "text/event-stream; charset=utf-8".to_string(),
                        vec![
                            ("Cache-Control".to_string(), "no-cache".to_string()),
                            ("Connection".to_string(), "keep-alive".to_string()),
                            ("Access-Control-Allow-Origin".to_string(), "*".to_string()),
                            (
                                "Deprecation".to_string(),
                                "@deprecated: use Streamable HTTP on /omni/mcp".to_string(),
                            ),
                            ("Sunset".to_string(), "2026-12-31".to_string()),
                        ],
                        sse_body.as_bytes().to_vec(),
                    )
                }
            }
            "/omni/mcp" => {
                if let Some(accept) = get_header(headers, "accept") {
                    let lower = accept.to_ascii_lowercase();
                    if lower.contains("text/event-stream") && !lower.contains("application/json") {
                        return (
                            405,
                            "application/json".to_string(),
                            vec![("Allow".to_string(), "POST, DELETE".to_string())],
                            json!({
                                "error": "Method Not Allowed: GET SSE streams are not enabled on /omni/mcp; use POST"
                            })
                            .to_string_compact()
                            .into_bytes(),
                        );
                    }
                }
                let supported: Vec<JsonValue> = crate::models::SUPPORTED_MCP_PROTOCOL_VERSIONS
                    .iter()
                    .map(|v| JsonValue::from(*v))
                    .collect();
                let capabilities = crate::models::build_server_capabilities(
                    &self.config,
                    crate::models::CapabilityScope::Global,
                    crate::models::LATEST_MCP_PROTOCOL_VERSION,
                );
                self.json_response(
                    200,
                    json!({
                        "endpoint": "/omni/mcp",
                        "protocol": "Streamable HTTP",
                        "server": "omni-mcp-gateway",
                        "version": env!("CARGO_PKG_VERSION"),
                        "supported_versions": JsonValue::Array(supported),
                        "capabilities": capabilities
                    }),
                )
            }
            _ if path.starts_with("/groups/") && path.ends_with("/mcp") => {
                if let Some(accept) = get_header(headers, "accept") {
                    let lower = accept.to_ascii_lowercase();
                    if lower.contains("text/event-stream") && !lower.contains("application/json") {
                        return (
                            405,
                            "application/json".to_string(),
                            vec![("Allow".to_string(), "POST, DELETE".to_string())],
                            json!({
                                "error": "Method Not Allowed: GET SSE streams are not enabled on /groups/<slug>/mcp; use POST"
                            })
                            .to_string_compact()
                            .into_bytes(),
                        );
                    }
                }
                let raw_slug = path
                    .strip_prefix("/groups/")
                    .and_then(|s| s.strip_suffix("/mcp"))
                    .unwrap_or("")
                    .trim();
                let slug = percent_decode(raw_slug);
                match self.registry.get_tool_group(&slug) {
                    Some(group) => {
                        let supported: Vec<JsonValue> =
                            crate::models::SUPPORTED_MCP_PROTOCOL_VERSIONS
                                .iter()
                                .map(|v| JsonValue::from(*v))
                                .collect();
                        let capabilities = crate::models::build_server_capabilities(
                            &self.config,
                            crate::models::CapabilityScope::ToolGroup(group.slug.clone()),
                            crate::models::LATEST_MCP_PROTOCOL_VERSION,
                        );
                        self.json_response(
                            200,
                            json!({
                                "endpoint": format!("/groups/{}/mcp", group.slug),
                                "protocol": "Streamable HTTP",
                                "server": format!("omni-group:{}", group.slug),
                                "group": group.slug,
                                "display_name": group.display_name,
                                "description": group.description,
                                "version": env!("CARGO_PKG_VERSION"),
                                "entries_count": group.entries.len() as i64,
                                "supported_versions": JsonValue::Array(supported),
                                "capabilities": capabilities
                            }),
                        )
                    }
                    None => self.json_response(
                        404,
                        json!({
                            "error": format!("Tool group '{}' not found", slug)
                        }),
                    ),
                }
            }
            "/api/plugin/manifest" => {
                let mut agent = "claude".to_string();
                let mut mode = "standard".to_string();
                let mut group: Option<String> = None;
                let mut gateway_url_param: Option<String> = None;
                let mut auth_env = "OMNI_AUTH_TOKEN".to_string();
                let mut transport: Option<String> = None;
                let mut allow_insecure_http = false;
                if let Some(q) = query {
                    for pair in q.split('&') {
                        if let Some((k, v)) = pair.split_once('=') {
                            let val = percent_decode(v.trim());
                            match k {
                                "agent" if !val.is_empty() => agent = val,
                                "mode" if !val.is_empty() => mode = val,
                                "group" if !val.is_empty() => group = Some(val),
                                "gateway_url" if !val.is_empty() => gateway_url_param = Some(val),
                                "auth_env" if !val.is_empty() => auth_env = val,
                                "transport" if !val.is_empty() => transport = Some(val),
                                "allow_insecure_http" => {
                                    allow_insecure_http = matches!(
                                        val.to_ascii_lowercase().as_str(),
                                        "true" | "1" | "yes"
                                    );
                                }
                                _ => {}
                            }
                        }
                    }
                }
                let default_gw = if mode.eq_ignore_ascii_case("enterprise")
                    && !self.config.public_base_url.starts_with("https://")
                {
                    "https://mcp.corp.example.com".to_string()
                } else {
                    self.config.public_base_url.clone()
                };
                let gw = gateway_url_param.unwrap_or(default_gw);
                match crate::extension::plugin::build_plugin_manifest_json(
                    &agent,
                    &mode,
                    &gw,
                    group.as_deref(),
                    &auth_env,
                    transport.as_deref(),
                    allow_insecure_http,
                ) {
                    Ok(manifest) => self.json_response(200, manifest),
                    Err(e) => self.json_response(400, json!({"error": e})),
                }
            }
            _ if path.ends_with("/mcp") => {
                let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
                if parts.len() == 2 && parts[1] == "mcp" {
                    let service_name = percent_decode(parts[0]);
                    let srv = self.registry.get_server(&service_name).or_else(|| {
                        if !service_name.starts_with("external-mcp:") {
                            self.registry.get_server(&format!("external-mcp:{}", service_name))
                        } else {
                            None
                        }
                    });
                    if let Some(srv) = srv {
                        return self.json_response(
                            200,
                            json!({
                                "service": srv.name,
                                "endpoint": path,
                                "protocol": "Streamable HTTP",
                                "status": srv.status.as_str(),
                                "tools_count": srv.tools.len() as i64,
                            }),
                        );
                    } else {
                        return self.json_response(
                            404,
                            json!({
                                "error": format!("Service '{}' not found", service_name)
                            }),
                        );
                    }
                }
                self.serve_static_or_index(path)
            }
            "/api/traces" => {
                let spans_guard = self.traces.read().unwrap();
                let spans: Vec<JsonValue> = spans_guard.iter().map(|s| s.to_json()).collect();
                self.json_response(
                    200,
                    json!({
                        "spans": JsonValue::Array(spans),
                        "total": spans_guard.len() as i64
                    }),
                )
            }
            "/api/audit" => {
                if !self.is_authorized(headers) {
                    return self.unauthorized_response("/api/audit");
                }
                let records = self.audit_store.list_records(Some(100));
                let recs_json: Vec<JsonValue> = records.iter().map(|r| r.to_json()).collect();
                let (verified, _) = self.audit_store.verify_chain();
                self.json_response(
                    200,
                    json!({
                        "head_hash": self.audit_store.get_head_hash(),
                        "total_records": recs_json.len() as i64,
                        "chain_verified": verified,
                        "records": JsonValue::Array(recs_json)
                    }),
                )
            }
            "/api/audit/verify" => {
                if !self.is_authorized(headers) {
                    return self.unauthorized_response("/api/audit/verify");
                }
                let (verified, count_or_idx) = self.audit_store.verify_chain();
                let (ext_valid, ext_count) = match &self.external_audit_sink {
                    Some(sink) => {
                        let (v, c) = sink.verify_integrity();
                        (Some(v), Some(c as i64))
                    }
                    None => (None, None),
                };
                if verified && ext_valid.unwrap_or(true) {
                    self.json_response(
                        200,
                        json!({
                            "verified": true,
                            "records_checked": count_or_idx as i64,
                            "algorithm": "SHA-256 (FIPS 180-4)",
                            "head_hash": self.audit_store.get_head_hash(),
                            "storage_backend": self.storage_backend_name.clone(),
                            "external_sink_verified": ext_valid.map(JsonValue::Bool).unwrap_or(JsonValue::Null),
                            "external_sink_records": ext_count.map(JsonValue::from).unwrap_or(JsonValue::Null),
                        }),
                    )
                } else {
                    self.json_response(
                        409,
                        json!({
                            "verified": false,
                            "corrupted_at_index": count_or_idx as i64,
                            "reason": "Hash mismatch in cryptographic Merkle chain",
                            "storage_backend": self.storage_backend_name.clone(),
                            "external_sink_verified": ext_valid.map(JsonValue::Bool).unwrap_or(JsonValue::Null),
                        }),
                    )
                }
            }
            "/api/codemode/types" => {
                let gen = self.gateway.generate_codemode_types(None, None);
                self.json_response(200, gen.to_json())
            }
            "/api/codemode/suspended" => {
                let qparams = parse_query_params(query);
                let include_preview = qparams
                    .get("include_preview")
                    .is_some_and(|v| v == "true" || v == "1");
                let frames = self.gateway.list_suspended_codemode_frames();
                let mut frames_json = Vec::with_capacity(frames.len());
                for f in frames {
                    let mut obj = f.to_json();
                    if let Some(entries) = obj.as_object_mut() {
                        entries.retain(|(k, _)| {
                            k != "script_source"
                                && k != "serialized_scope"
                                && k != "pending_arguments"
                                && k != "frame_hmac"
                        });
                        entries.push(("redacted".to_string(), JsonValue::Bool(true)));
                        if include_preview {
                            entries.push((
                                "script_preview".to_string(),
                                JsonValue::from(PIIRedactor::redact_text(&f.script_source)),
                            ));
                            entries.push((
                                "scope_preview".to_string(),
                                PIIRedactor::redact_payload(&f.serialized_scope),
                            ));
                            entries.push((
                                "pending_arguments_preview".to_string(),
                                PIIRedactor::redact_payload(&f.pending_arguments),
                            ));
                        }
                    }
                    frames_json.push(obj);
                }
                self.json_response(
                    200,
                    json!({
                        "total": frames_json.len() as i64,
                        "suspended_frames": JsonValue::Array(frames_json)
                    }),
                )
            }
            "/api/callbacks" => {
                let callbacks: Vec<JsonValue> = self
                    .upstream_manager
                    .callback_hub
                    .list_pending_callbacks()
                    .into_iter()
                    .map(|c| c.to_json())
                    .collect();
                self.json_response(
                    200,
                    json!({
                        "total": callbacks.len() as i64,
                        "callbacks": JsonValue::Array(callbacks)
                    }),
                )
            }
            "/api/telemetry/otlp/status" => {
                if let Some(ref worker) = self.otlp_worker {
                    self.json_response(200, worker.status().to_json())
                } else {
                    let mut hist = crate::telemetry::LatencyHistogram::default();
                    if let Ok(guard) = self.traces.read() {
                        for span in guard.iter() {
                            hist.record(span.duration_us, &span.status);
                        }
                    }
                    let (p50, p95, p99) = hist.percentiles();
                    self.json_response(
                        200,
                        json!({
                            "endpoint": JsonValue::Null,
                            "running": false,
                            "flush_interval_ms": self.config.otlp_flush_interval_ms as i64,
                            "queued_spans": 0i64,
                            "total_exported": 0i64,
                            "total_failed": 0i64,
                            "latency_quantiles_us": {
                                "p50": p50 as i64,
                                "p95": p95 as i64,
                                "p99": p99 as i64,
                            },
                            "storage_backend": self.storage_backend_name.clone(),
                        }),
                    )
                }
            }
            "/api/oauth/callback" => {
                let qparams = parse_query_params(query);
                let state = qparams.get("state").cloned().unwrap_or_default();
                let code = qparams.get("code").cloned().unwrap_or_default();
                let direct_token = qparams.get("access_token").cloned();
                let callback_iss = qparams.get("iss").cloned();
                if state.is_empty() {
                    return self.json_response(400, json!({"error": "Missing OAuth 'state' parameter"}));
                }
                if direct_token.as_deref().is_some_and(|t| !t.is_empty())
                    && self.config.env.eq_ignore_ascii_case("production")
                {
                    return self.json_response(
                        400,
                        json!({"error": "Direct access_token query parameter is forbidden when OMNI_ENV=production; use authorization_code PKCE exchange"}),
                    );
                }
                // Multi-replica HA lookup: check durable `omni_oauth_flows` first, then local map
                let flow = if let Some(rec) = self.registry.take_oauth_flow(&state) {
                    OAuthPendingFlow {
                        server_name: rec.server_name,
                        code_verifier: rec.code_verifier,
                        redirect_uri: rec.redirect_uri,
                        token_endpoint: rec.token_url,
                        client_id: rec.client_id,
                        scope: "mcp:tools".to_string(),
                        expected_issuer: rec.expected_issuer,
                        created_at: rec.created_at,
                    }
                } else {
                    let local = {
                        let mut guard = self.oauth_pending_flows.write().unwrap();
                        guard.remove(&state)
                    };
                    match local {
                        Some(f) => f,
                        None => {
                            return self.json_response(
                                400,
                                json!({"error": "Invalid or expired OAuth state"}),
                            );
                        }
                    }
                };
                if now_epoch_secs() - flow.created_at > 600.0 {
                    return self.json_response(400, json!({"error": "OAuth PKCE state expired"}));
                }
                // RFC 9207 Authorization Server Issuer Identification enforcement
                if let Some(ref expected_iss) = flow.expected_issuer {
                    let got = callback_iss
                        .as_deref()
                        .map(|s| s.trim_end_matches('/'));
                    if got != Some(expected_iss.trim_end_matches('/')) {
                        return self.json_response(
                            400,
                            json!({
                                "error": "OAuth RFC 9207 issuer ('iss') mismatch",
                                "expected_issuer": expected_iss.as_str(),
                                "received_issuer": callback_iss
                            }),
                        );
                    }
                }

                let token_store = UpstreamOAuthTokenStore::new(&self.config.secrets_dir, None)
                    .with_registry(self.registry.clone());
                let token_record = if let Some(tok) = direct_token.filter(|s| !s.is_empty()) {
                    OAuthTokenRecord {
                        access_token: tok,
                        refresh_token: qparams.get("refresh_token").cloned(),
                        expires_at: Some(now_epoch_secs() + 3600.0),
                        token_endpoint: if flow.token_endpoint.is_empty() {
                            None
                        } else {
                            Some(flow.token_endpoint.clone())
                        },
                        client_id: Some(flow.client_id.clone()),
                        scope: Some(flow.scope.clone()),
                    }
                } else if !code.is_empty() && !flow.token_endpoint.is_empty() {
                    if let Err(e) = crate::upstream::http::validate_upstream_url_and_resolve(
                        &flow.token_endpoint,
                        self.config.allow_loopback_upstream,
                    ) {
                        return self.json_response(403, json!({"error": e}));
                    }
                    let form_body = UpstreamOAuthTokenStore::build_auth_code_exchange_body(
                        &flow.client_id,
                        &code,
                        &flow.redirect_uri,
                        &flow.code_verifier,
                    );
                    let mut hdrs = HashMap::new();
                    hdrs.insert(
                        "Content-Type".to_string(),
                        "application/x-www-form-urlencoded".to_string(),
                    );
                    hdrs.insert("Accept".to_string(), "application/json".to_string());
                    let http = crate::data_plane::HttpDownstreamClient::new();
                    match http.post_json(&flow.token_endpoint, form_body.as_bytes(), Some(&hdrs)) {
                        Ok(bytes) => {
                            let parsed = String::from_utf8(bytes)
                                .ok()
                                .and_then(|s| JsonValue::parse(&s).ok())
                                .unwrap_or_else(JsonValue::object);
                            let Some(access) = parsed
                                .get("access_token")
                                .and_then(|v| v.as_str())
                                .map(String::from)
                            else {
                                return self.json_response(
                                    502,
                                    json!({"error": "OAuth token endpoint did not return access_token"}),
                                );
                            };
                            OAuthTokenRecord {
                                access_token: access,
                                refresh_token: parsed
                                    .get("refresh_token")
                                    .and_then(|v| v.as_str())
                                    .map(String::from),
                                expires_at: parsed
                                    .get("expires_in")
                                    .and_then(|v| v.as_f64())
                                    .map(|e| now_epoch_secs() + e),
                                token_endpoint: Some(flow.token_endpoint.clone()),
                                client_id: Some(flow.client_id.clone()),
                                scope: Some(flow.scope.clone()),
                            }
                        }
                        Err(e) => {
                            return self.json_response(
                                502,
                                json!({"error": format!("OAuth code exchange failed: {}", e)}),
                            );
                        }
                    }
                } else {
                    return self.json_response(
                        400,
                        json!({"error": "Missing OAuth 'code' or token_endpoint for exchange"}),
                    );
                };

                if let Err(e) = token_store.save_token_record(&flow.server_name, &token_record) {
                    return self.json_response(
                        500,
                        json!({"error": format!("Failed to seal OAuth token: {}", e)}),
                    );
                }
                self.event_bus.publish(
                    "oauth.connected",
                    json!({"server_name": flow.server_name.clone()}),
                );
                self.json_response(
                    200,
                    json!({
                        "connected": true,
                        "server_name": flow.server_name,
                        "encryption": if cfg!(feature = "tls-rustls") { "ChaCha20-Poly1305" } else { "SHA256-CTR-HMAC" }
                    }),
                )
            }
            _ if path.starts_with("/api/oauth/authorize/") => {
                let raw_server = path
                    .strip_prefix("/api/oauth/authorize/")
                    .unwrap_or("")
                    .trim();
                let server_name = percent_decode(raw_server);
                if server_name.is_empty() {
                    return self.json_response(400, json!({"error": "Server name is required"}));
                }
                let qparams = parse_query_params(query);
                let authorize_endpoint = qparams
                    .get("authorize_endpoint")
                    .cloned()
                    .unwrap_or_else(|| "https://auth.example.com/oauth/authorize".to_string());
                let token_endpoint = qparams.get("token_endpoint").cloned().unwrap_or_default();
                if !token_endpoint.is_empty() {
                    if let Err(e) = validate_url_static_ssrf(
                        &token_endpoint,
                        self.config.allow_loopback_upstream,
                    ) {
                        return self.json_response(403, json!({"error": e}));
                    }
                }
                let client_id = qparams
                    .get("client_id")
                    .cloned()
                    .unwrap_or_else(|| "omni-mcp-gateway".to_string());
                let scope = qparams
                    .get("scope")
                    .cloned()
                    .unwrap_or_else(|| "mcp:tools".to_string());
                let redirect_uri = qparams.get("redirect_uri").cloned().unwrap_or_else(|| {
                    format!(
                        "{}/api/v1/oauth/callback",
                        self.config.public_base_url.trim_end_matches('/')
                    )
                });

                let (verifier, challenge) = UpstreamOAuthTokenStore::generate_pkce_pair();
                let state = format!("st_{}", generate_ulid());
                let auth_url = UpstreamOAuthTokenStore::build_authorization_url(
                    &authorize_endpoint,
                    &client_id,
                    &redirect_uri,
                    &scope,
                    &state,
                    &challenge,
                );
                let expected_issuer = qparams
                    .get("issuer")
                    .or_else(|| qparams.get("expected_issuer"))
                    .map(|s| s.trim().trim_end_matches('/').to_string())
                    .filter(|s| !s.is_empty());
                let now_ts = now_epoch_secs();
                self.registry
                    .save_oauth_flow(&crate::models::OAuthFlowRecord {
                        state: state.clone(),
                        server_name: server_name.clone(),
                        elicitation_id: qparams.get("elicitation_id").cloned(),
                        code_verifier: verifier.clone(),
                        token_url: token_endpoint.clone(),
                        client_id: client_id.clone(),
                        redirect_uri: redirect_uri.clone(),
                        expected_issuer: expected_issuer.clone(),
                        created_at: now_ts,
                        expires_at: now_ts + 600.0,
                    });
                self.oauth_pending_flows.write().unwrap().insert(
                    state.clone(),
                    OAuthPendingFlow {
                        server_name: server_name.clone(),
                        code_verifier: verifier,
                        redirect_uri: redirect_uri.clone(),
                        token_endpoint,
                        client_id,
                        scope,
                        expected_issuer,
                        created_at: now_ts,
                    },
                );
                self.json_response(
                    200,
                    json!({
                        "server_name": server_name,
                        "authorization_url": auth_url,
                        "state": state,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "redirect_uri": redirect_uri,
                    }),
                )
            }
            "/api/vfs/tree" | "/api/v1/vfs/tree" => {
                let qparams = parse_query_params(query);
                let group_slug = qparams.get("group").cloned().filter(|s| !s.is_empty());
                let service_name = qparams.get("service").cloned().filter(|s| !s.is_empty());

                let mut tool_nodes: Vec<JsonValue> = Vec::new();
                let mut resource_nodes: Vec<JsonValue> = Vec::new();
                if let Some(ref slug) = group_slug {
                    let group = match self.registry.get_tool_group(slug) {
                        Some(g) => g,
                        None => {
                            return self.json_response(
                                404,
                                json!({"error": format!("Tool group '{}' not found", slug)}),
                            );
                        }
                    };
                    let mut seen_servers = std::collections::HashSet::new();
                    for entry in &group.entries {
                        if let Some(srv) = self.cache.get_server_arc(&entry.server_name) {
                            for (t_name, tool) in &srv.tools {
                                if tool.status != crate::models::ToolStatus::Enabled {
                                    continue;
                                }
                                if let Some(ref only_t) = entry.tool_name {
                                    if only_t != t_name {
                                        continue;
                                    }
                                }
                                tool_nodes.push(json!({
                                    "name": format!("{}_{}", entry.server_name, t_name),
                                    "kind": "tool",
                                    "mimeType": "text/x-shellscript",
                                    "description": tool.description.clone()
                                }));
                            }
                            if seen_servers.insert(entry.server_name.clone()) {
                                for res in &srv.external_resources {
                                    resource_nodes.push(json!({
                                        "name": res.name.clone(),
                                        "kind": "resource",
                                        "uri": format!("ext://{}/{}", srv.name, res.uri),
                                        "mimeType": res.mime_type.clone().unwrap_or_else(|| "application/json".to_string())
                                    }));
                                }
                            }
                        }
                    }
                } else if let Some(ref srv_name) = service_name {
                    let srv = match self.cache.get_server_arc(srv_name) {
                        Some(s) => s,
                        None => {
                            return self.json_response(
                                404,
                                json!({"error": format!("Service '{}' not found", srv_name)}),
                            );
                        }
                    };
                    for (t_name, tool) in &srv.tools {
                        if tool.status != crate::models::ToolStatus::Enabled {
                            continue;
                        }
                        tool_nodes.push(json!({
                            "name": t_name.clone(),
                            "kind": "tool",
                            "mimeType": "text/x-shellscript",
                            "description": tool.description.clone()
                        }));
                    }
                    for res in &srv.external_resources {
                        resource_nodes.push(json!({
                            "name": res.name.clone(),
                            "kind": "resource",
                            "uri": format!("ext://{}/{}", srv.name, res.uri),
                            "mimeType": res.mime_type.clone().unwrap_or_else(|| "application/json".to_string())
                        }));
                    }
                } else {
                    for srv in self.cache.list_servers() {
                        for (t_name, tool) in &srv.tools {
                            if tool.status != crate::models::ToolStatus::Enabled {
                                continue;
                            }
                            tool_nodes.push(json!({
                                "name": format!("{}_{}", srv.name, t_name),
                                "kind": "tool",
                                "mimeType": "text/x-shellscript",
                                "description": tool.description.clone()
                            }));
                        }
                        for res in &srv.external_resources {
                            resource_nodes.push(json!({
                                "name": res.name.clone(),
                                "kind": "resource",
                                "uri": format!("ext://{}/{}", srv.name, res.uri),
                                "mimeType": res.mime_type.clone().unwrap_or_else(|| "application/json".to_string())
                            }));
                        }
                    }
                }

                let skill_scope = crate::control_plane::SkillAccessScope {
                    group_slug: group_slug.clone(),
                    server_scope: service_name.clone(),
                };
                let skill_nodes: Vec<JsonValue> = self
                    .skills
                    .list_skills(&skill_scope)
                    .iter()
                    .map(|sk| {
                        let files: Vec<JsonValue> = sk
                            .files
                            .iter()
                            .map(|f| {
                                json!({
                                    "name": f.path.clone(),
                                    "kind": "resource",
                                    "uri": format!("skill://{}/{}", sk.slug, f.path),
                                    "mimeType": f.mime_type.clone(),
                                    "size": f.size_bytes as i64,
                                    "digest": format!("sha256:{}", f.sha256)
                                })
                            })
                            .collect();
                        json!({
                            "name": sk.slug.clone(),
                            "kind": "directory",
                            "uri": format!("skill://{}/SKILL.md", sk.slug),
                            "children": JsonValue::Array(files)
                        })
                    })
                    .collect();

                let mut root_children = Vec::new();
                if !tool_nodes.is_empty() {
                    root_children.push(json!({
                        "name": "tools",
                        "kind": "directory",
                        "children": JsonValue::Array(tool_nodes)
                    }));
                }
                if !resource_nodes.is_empty() {
                    root_children.push(json!({
                        "name": "resources",
                        "kind": "directory",
                        "children": JsonValue::Array(resource_nodes)
                    }));
                }
                if !skill_nodes.is_empty() {
                    root_children.push(json!({
                        "name": "skills",
                        "kind": "directory",
                        "children": JsonValue::Array(skill_nodes)
                    }));
                }
                root_children.push(json!({
                    "name": "search",
                    "kind": "search",
                    "mimeType": "text/x-shellscript"
                }));

                let scope_label = group_slug
                    .as_ref()
                    .map(|g| format!("group:{g}"))
                    .or_else(|| service_name.as_ref().map(|s| format!("service:{s}")))
                    .unwrap_or_else(|| "fleet".to_string());
                let mount_flag = group_slug
                    .as_ref()
                    .map(|g| format!("--group {g}"))
                    .or_else(|| service_name.as_ref().map(|s| format!("--service {s}")))
                    .unwrap_or_default();
                let suffix = if mount_flag.is_empty() {
                    String::new()
                } else {
                    format!(" {mount_flag}")
                };

                self.json_response(
                    200,
                    json!({
                        "scope": scope_label,
                        "tree": {
                            "name": "/",
                            "kind": "directory",
                            "children": JsonValue::Array(root_children)
                        },
                        "commands": {
                            "cli_tree": format!("omni fs tree{suffix}"),
                            "fuse3": format!("omni mount /mnt/omni{suffix}"),
                            "virtiofs": format!("omni virtiofs /run/omni-virtiofs.sock{suffix}")
                        }
                    }),
                )
            }
            "/api/groups" | "/api/v1/groups" => {
                let groups: Vec<JsonValue> = self
                    .registry
                    .list_tool_groups()
                    .into_iter()
                    .map(|g| g.to_json())
                    .collect();
                self.json_response(
                    200,
                    json!({
                        "total": groups.len() as i64,
                        "groups": JsonValue::Array(groups)
                    }),
                )
            }
            _ => self.serve_static_or_index(path),
        }
    }

    pub(crate) fn handle_delete(
        &self,
        path: &str,
        _headers: &HashMap<String, String>,
    ) -> (u16, String, Vec<(String, String)>, Vec<u8>) {
        if Self::is_mcp_route(path) {
            return (204, "text/plain".to_string(), Vec::new(), Vec::new());
        }
        if let Some(exec_id) = path
            .strip_prefix("/api/codemode/suspended/")
            .or_else(|| path.strip_prefix("/api/v1/codemode/suspended/"))
        {
            let exec_id = percent_decode(exec_id.trim());
            if exec_id.is_empty() {
                return self.json_response(400, json!({"error": "execution_id is required"}));
            }
            let removed = self.gateway.delete_suspended_codemode_frame(&exec_id);
            if removed.is_some() {
                self.event_bus.publish(
                    "codemode.suspended_cancelled",
                    json!({"execution_id": exec_id.clone()}),
                );
            }
            return self.json_response(
                200,
                json!({"success": removed.is_some(), "execution_id": exec_id}),
            );
        }
        if let Some(hook_id) = path
            .strip_prefix("/api/wasm-hooks/")
            .or_else(|| path.strip_prefix("/api/v1/wasm-hooks/"))
        {
            #[cfg(not(feature = "sandbox-wasm"))]
            {
                let _ = hook_id;
                return self.json_response(
                    501,
                    json!({"error": "Wasm policy hooks require the 'sandbox-wasm' Cargo feature"}),
                );
            }
            #[cfg(feature = "sandbox-wasm")]
            {
                let id = percent_decode(hook_id.trim());
                if id.is_empty() {
                    return self.json_response(400, json!({"error": "Hook id is required"}));
                }
                let removed = self.registry.wasm_hooks.delete(&id);
                if removed.is_some() {
                    self.event_bus
                        .publish("wasm_hooks.deleted", json!({"id": id.clone()}));
                }
                return self.json_response(200, json!({"success": removed.is_some(), "id": id}));
            }
        }
        if let Some(source_id) = path
            .strip_prefix("/api/skills/sources/")
            .or_else(|| path.strip_prefix("/api/v1/skills/sources/"))
        {
            let id = percent_decode(source_id.trim());
            if id.is_empty() {
                return self
                    .json_response(400, json!({"error": "Skill sync source id is required"}));
            }
            let removed = self.skill_sync_sources.delete(&id);
            if removed.is_some() {
                self.event_bus
                    .publish("skills.source_deleted", json!({"id": id.clone()}));
            }
            return self.json_response(200, json!({"success": removed.is_some(), "id": id}));
        }
        if let Some(slug) = path
            .strip_prefix("/api/skills/")
            .or_else(|| path.strip_prefix("/api/v1/skills/"))
        {
            let slug = percent_decode(slug.trim());
            if slug.is_empty() {
                return self.json_response(400, json!({"error": "Skill slug is required"}));
            }
            let removed = self.registry.delete_skill(&slug);
            if let Some(ref sk) = removed {
                let mut ev = json!({"slug": slug.clone()});
                if let Some(ref g) = sk.group_slug {
                    ev.insert("group_slug", JsonValue::from(g.as_str()));
                }
                if let Some(ref s) = sk.server_scope {
                    ev.insert("server_scope", JsonValue::from(s.as_str()));
                }
                self.event_bus.publish("skills.deleted", ev);
            }
            return self.json_response(200, json!({"success": removed.is_some(), "slug": slug}));
        }
        if let Some(slug) = path
            .strip_prefix("/api/groups/")
            .or_else(|| path.strip_prefix("/api/v1/groups/"))
        {
            let slug = percent_decode(slug.trim());
            if slug.is_empty() {
                return self.json_response(400, json!({"error": "Group slug is required"}));
            }
            let removed = self.registry.delete_tool_group(&slug);
            if removed.is_some() {
                self.event_bus.publish(
                    "group.updated",
                    json!({"slug": slug.clone(), "action": "deleted"}),
                );
            }
            return self.json_response(200, json!({"success": removed.is_some(), "slug": slug}));
        }
        if (path.starts_with("/api/servers/external/")
            || path.starts_with("/api/v1/servers/external/"))
            && !path.ends_with("/inspect")
            && !path.ends_with("/rediscover")
            && path != "/api/servers/external/register"
            && path != "/api/v1/servers/external/register"
        {
            let name_part = path
                .strip_prefix("/api/servers/external/")
                .or_else(|| path.strip_prefix("/api/v1/servers/external/"))
                .unwrap();
            let raw_name = name_part
                .strip_suffix("/deregister")
                .unwrap_or(name_part)
                .trim();
            if raw_name.is_empty() {
                return self.json_response(400, json!({"error": "Server name is required"}));
            }
            let raw_name = percent_decode(raw_name);
            let server_name = if raw_name.starts_with("external-mcp:")
                || self.registry.get_server(&raw_name).is_some()
            {
                raw_name
            } else {
                format!("external-mcp:{}", raw_name)
            };

            self.upstream_manager.deregister_server(&server_name);
            let removed = self.registry.remove_server(&server_name);
            self.cache.refresh_now();
            self.gateway.semantic_cache.invalidate_service(&server_name);
            if removed.is_some() {
                self.event_bus.publish(
                    "server.updated",
                    json!({"server_name": server_name.clone(), "action": "deregistered"}),
                );
            }
            return self.json_response(200, json!({"success": removed.is_some()}));
        }

        self.json_response(404, json!({"error": format!("Route '{}' not found", path)}))
    }

    pub(crate) fn handle_rest_post(
        &self,
        path: &str,
        headers: &HashMap<String, String>,
        actor: &str,
        token: &str,
        traceparent: Option<&str>,
        parsed_body: Result<JsonValue, String>,
    ) -> (u16, String, Vec<(String, String)>, Vec<u8>) {
        let body = parsed_body.unwrap_or_else(|_| JsonValue::object());

        // 3. Control Plane Management APIs
        match path {
            "/api/servers/external/register" | "/api/v1/servers/external/register" => {
                let raw_name = body
                    .get("name")
                    .or_else(|| body.get("slug"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .trim();
                let raw_name = percent_decode(raw_name);
                let raw_name = raw_name.trim();
                if raw_name.is_empty() {
                    return self.json_response(400, json!({"error": "Field 'name' is required"}));
                }
                let server_name = if raw_name.starts_with("external-mcp:") {
                    raw_name.to_string()
                } else {
                    format!("external-mcp:{}", raw_name)
                };

                // Check identifier collision for server name
                if let Err(coll) = self.registry.check_identifier_collisions(&server_name, &[]) {
                    return self.json_response(
                        409,
                        json!({
                            "error": "IDENTIFIER_COLLISION",
                            "sanitized": coll.sanitized,
                            "first_raw": coll.first_raw,
                            "second_raw": coll.second_raw
                        }),
                    );
                }

                let display_name = body
                    .get("display_name")
                    .or_else(|| body.get("displayName"))
                    .and_then(|x| x.as_str())
                    .unwrap_or(raw_name);
                let description = body
                    .get("description")
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                let owner_team = body
                    .get("owner_team")
                    .or_else(|| body.get("owningTeam"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("platform");

                let (transport_type, transport_val) = match body.get("transport") {
                    Some(v) if v.is_object() => {
                        let tt = v
                            .get("transport")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string();
                        (tt, v.clone())
                    }
                    Some(v) if v.is_string() => {
                        let tt = v.as_str().unwrap_or("").to_string();
                        let mut cfg = if let Some(sub) = body.get(&tt).and_then(|x| x.as_object()) {
                            let mut map = body.clone();
                            for (k, val) in sub {
                                map.insert(k.clone(), val.clone());
                            }
                            map
                        } else {
                            body.clone()
                        };
                        cfg.insert("transport", tt.clone());
                        (tt, cfg)
                    }
                    _ => {
                        return self
                            .json_response(400, json!({"error": "Field 'transport' is required"}))
                    }
                };

                let transport_config = match transport_type.as_str() {
                    "stdio" => {
                        let command = match transport_val.get("command").and_then(|x| x.as_str()) {
                            Some(c) if !c.trim().is_empty() => c.trim().to_string(),
                            _ => return self.json_response(400, json!({"error": "stdio transport requires non-empty 'command'"})),
                        };

                        let args: Vec<String> = transport_val
                            .get("args")
                            .and_then(|a| a.as_array())
                            .map(|arr| arr.iter().filter_map(|x| x.as_str()).map(|s| s.to_string()).collect())
                            .unwrap_or_default();

                        let mut env_refs = std::collections::BTreeMap::new();
                        if let Some(obj) = transport_val.get("env_refs").and_then(|e| e.as_object()) {
                            for (k, v) in obj {
                                if let Some(v_str) = v.as_str() {
                                    if let Err(e) = crate::upstream::secrets::validate_secret_ref_syntax(v_str) {
                                        return self.json_response(400, json!({"error": e}));
                                    }
                                    env_refs.insert(k.clone(), v_str.to_string());
                                }
                            }
                        }

                        let cwd = transport_val.get("cwd").and_then(|x| x.as_str()).map(|s| s.to_string());

                        let canonical_cmd = match crate::upstream::stdio::check_stdio_command_allowlist(&command, &self.config.stdio_allowlist) {
                            Ok(canon) => canon.to_string_lossy().to_string(),
                            Err(e) => return self.json_response(403, json!({"error": e})),
                        };

                        crate::models::UpstreamTransportConfig::Stdio {
                            command,
                            canonical_command: canonical_cmd,
                            args,
                            env_refs,
                            cwd,
                        }
                    }
                    "streamable_http" => {
                        let url = match transport_val.get("url").and_then(|x| x.as_str()) {
                            Some(u) if !u.trim().is_empty() => u.trim().to_string(),
                            _ => return self.json_response(400, json!({"error": "streamable_http transport requires non-empty 'url'"})),
                        };

                        let bearer_ref = match transport_val.get("bearer_ref").and_then(|x| x.as_str()) {
                            Some(b) if !b.trim().is_empty() => {
                                if let Err(e) = crate::upstream::secrets::validate_secret_ref_syntax(b) {
                                    return self.json_response(400, json!({"error": e}));
                                }
                                Some(b.to_string())
                            }
                            _ => None,
                        };

                        let mut header_refs = std::collections::BTreeMap::new();
                        if let Some(obj) = transport_val.get("header_refs").and_then(|h| h.as_object()) {
                            for (k, v) in obj {
                                if let Some(v_str) = v.as_str() {
                                    if let Err(e) = crate::upstream::secrets::validate_secret_ref_syntax(v_str) {
                                        return self.json_response(400, json!({"error": e}));
                                    }
                                    header_refs.insert(k.clone(), v_str.to_string());
                                }
                            }
                        }

                        let session_mode = match transport_val.get("session_mode").and_then(|x| x.as_str()) {
                            Some("stateless") => crate::models::SessionMode::Stateless,
                            _ => crate::models::SessionMode::Stateful,
                        };

                        if let Err(e) = crate::upstream::http::validate_upstream_url_and_resolve(&url, self.config.allow_loopback_upstream) {
                            if e.contains("-32014") {
                                return self.json_response(400, json!({"error": e, "code": -32014}));
                            } else if e.contains("SSRF Guard") {
                                return self.json_response(403, json!({"error": e}));
                            } else {
                                return self.json_response(400, json!({"error": e}));
                            }
                        }

                        crate::models::UpstreamTransportConfig::StreamableHttp {
                            url,
                            bearer_ref,
                            header_refs,
                            session_mode,
                        }
                    }
                    other => return self.json_response(400, json!({"error": format!("Unsupported transport '{}'; use 'stdio' or 'streamable_http'", other)})),
                };

                let mut server = crate::models::ServerRecord::new(
                    &server_name,
                    display_name,
                    description,
                    owner_team,
                );
                server.protocol = crate::models::ProtocolType::ExternalMcp;
                server.upstream_config = Some(transport_config);
                server.sync_interval_sec = body.get("sync_interval_sec").and_then(|x| x.as_u64());
                if let Some(pol) = body.get("upstream_policy").and_then(|x| x.as_str()) {
                    server.upstream_policy = crate::models::UpstreamPolicy::from_str(pol);
                }
                if let Some(spol) = body
                    .get("sampling_elicitation_policy")
                    .and_then(|x| x.as_str())
                {
                    server.sampling_elicitation_policy =
                        crate::models::SamplingElicitationPolicy::from_str(spol);
                }

                // Initial tool, resource & prompt discovery
                let initial_tools = match self.upstream_manager.fetch_tools(&server) {
                    Ok(tools) => {
                        if let Err(coll) = self
                            .registry
                            .check_identifier_collisions(&server_name, &tools)
                        {
                            return self.json_response(
                                409,
                                json!({
                                    "error": "IDENTIFIER_COLLISION",
                                    "sanitized": coll.sanitized,
                                    "first_raw": coll.first_raw,
                                    "second_raw": coll.second_raw
                                }),
                            );
                        }
                        tools
                    }
                    Err(_) => Vec::new(),
                };
                if let Ok(res) = self.upstream_manager.fetch_resources(&server) {
                    server.external_resources = res;
                }
                if let Ok(pr) = self.upstream_manager.fetch_prompts(&server) {
                    server.external_prompts = pr;
                }

                let registered = self.registry.register_server(server);
                if !initial_tools.is_empty() {
                    let _ = self
                        .registry
                        .apply_external_sync(&server_name, initial_tools);
                }
                self.cache.refresh_now();
                self.event_bus.publish(
                    "server.updated",
                    json!({"server_name": server_name.clone(), "action": "registered"}),
                );

                self.json_response(
                    200,
                    json!({
                        "success": true,
                        "server": registered.to_json()
                    }),
                )
            }
            _ if (path.starts_with("/api/servers/external/")
                || path.starts_with("/api/v1/servers/external/"))
                && path.ends_with("/rediscover") =>
            {
                let name_part = path
                    .strip_prefix("/api/servers/external/")
                    .or_else(|| path.strip_prefix("/api/v1/servers/external/"))
                    .unwrap();
                let raw_name = name_part
                    .strip_suffix("/rediscover")
                    .unwrap_or(name_part)
                    .trim();
                let raw_name = percent_decode(raw_name);
                let server_name = if raw_name.starts_with("external-mcp:")
                    || self.registry.get_server(&raw_name).is_some()
                {
                    raw_name
                } else {
                    format!("external-mcp:{}", raw_name)
                };

                let server = match self.registry.get_server(&server_name) {
                    Some(s) => s,
                    None => {
                        return self.json_response(
                            404,
                            json!({"error": format!("Server '{}' not found", server_name)}),
                        )
                    }
                };

                if !self.upstream_manager.try_lock_rediscovery(&server_name) {
                    return self.json_response(
                        409,
                        json!({"error": "Rediscovery already in progress for server"}),
                    );
                }

                let fetch_res = self.upstream_manager.fetch_tools(&server);
                self.upstream_manager.unlock_rediscovery(&server_name);

                let tools = match fetch_res {
                    Ok(t) => t,
                    Err(e) => {
                        return self.json_response(
                            502,
                            json!({"error": format!("Upstream tools/list failed: {}", e)}),
                        )
                    }
                };

                if let Err(coll) = self
                    .registry
                    .check_identifier_collisions(&server_name, &tools)
                {
                    return self.json_response(
                        409,
                        json!({
                            "error": "IDENTIFIER_COLLISION",
                            "sanitized": coll.sanitized,
                            "first_raw": coll.first_raw,
                            "second_raw": coll.second_raw
                        }),
                    );
                }

                match self.registry.apply_external_sync(&server_name, tools) {
                    Ok(sync_res) => {
                        self.cache.refresh_now();
                        self.gateway.semantic_cache.invalidate_service(&server_name);
                        self.event_bus.publish(
                            "server.updated",
                            json!({
                                "server_name": server_name.clone(),
                                "action": "rediscovered",
                                "added": sync_res.added as i64,
                                "updated": sync_res.updated as i64,
                                "retired": sync_res.retired as i64
                            }),
                        );
                        self.json_response(
                            200,
                            json!({
                                "success": true,
                                "added": sync_res.added as i64,
                                "updated": sync_res.updated as i64,
                                "retired": sync_res.retired as i64,
                                "unchanged": sync_res.unchanged as i64,
                                "pending_human_conflicts": sync_res.pending_human_conflicts as i64
                            }),
                        )
                    }
                    Err(e) => self.json_response(500, json!({"error": e})),
                }
            }
            _ if (path.starts_with("/api/servers/external/")
                || path.starts_with("/api/v1/servers/external/"))
                && path.ends_with("/deregister") =>
            {
                let name_part = path
                    .strip_prefix("/api/servers/external/")
                    .or_else(|| path.strip_prefix("/api/v1/servers/external/"))
                    .unwrap();
                let raw_name = name_part
                    .strip_suffix("/deregister")
                    .unwrap_or(name_part)
                    .trim();
                let raw_name = percent_decode(raw_name);
                let server_name = if raw_name.starts_with("external-mcp:")
                    || self.registry.get_server(&raw_name).is_some()
                {
                    raw_name
                } else {
                    format!("external-mcp:{}", raw_name)
                };

                self.upstream_manager.deregister_server(&server_name);
                let removed = self.registry.remove_server(&server_name);
                self.cache.refresh_now();
                self.gateway.semantic_cache.invalidate_service(&server_name);
                if removed.is_some() {
                    self.event_bus.publish(
                        "server.updated",
                        json!({"server_name": server_name.clone(), "action": "deregistered"}),
                    );
                }
                self.json_response(200, json!({"success": removed.is_some()}))
            }
            "/api/crawler/trigger" => {
                let res = self.crawler.run_discovery_workflow();
                self.cache.refresh_now();
                self.event_bus
                    .publish("registry.reloaded", json!({"source": "crawler"}));
                self.json_response(200, res)
            }
            "/api/tools/toggle_status" => {
                let s_name = body
                    .get("serverName")
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                let decoded_s_name = percent_decode(s_name);
                let t_name = body.get("toolName").and_then(|x| x.as_str()).unwrap_or("");
                let status_str = body
                    .get("status")
                    .and_then(|x| x.as_str())
                    .unwrap_or("ENABLED");
                let new_status = ToolStatus::from_str(status_str);
                let ok = self
                    .registry
                    .toggle_tool_status(&decoded_s_name, t_name, new_status);
                self.cache.refresh_now();
                self.gateway
                    .semantic_cache
                    .invalidate_service(&decoded_s_name);
                if ok {
                    self.event_bus.publish(
                        "tool.updated",
                        json!({
                            "server_name": decoded_s_name.clone(),
                            "tool_name": t_name,
                            "status": status_str,
                            "action": "status_toggled"
                        }),
                    );
                }
                self.json_response(200, json!({"success": ok}))
            }
            "/api/servers/toggle_status" => {
                let s_name = body
                    .get("serverName")
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                let decoded_s_name = percent_decode(s_name);
                let status_str = body
                    .get("status")
                    .and_then(|x| x.as_str())
                    .unwrap_or("ENABLED");
                let new_status = ToolStatus::from_str(status_str);
                let ok = self
                    .registry
                    .toggle_server_status(&decoded_s_name, new_status);
                self.cache.refresh_now();
                if ok {
                    self.event_bus.publish(
                        "server.updated",
                        json!({
                            "server_name": decoded_s_name.clone(),
                            "status": status_str,
                            "action": "status_toggled"
                        }),
                    );
                }
                self.json_response(200, json!({"success": ok}))
            }
            "/api/tools/propose_update" => {
                let s_name = body
                    .get("serverName")
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                let t_name = body.get("toolName").and_then(|x| x.as_str()).unwrap_or("");
                let new_desc = body.get("description").and_then(|x| x.as_str());
                let new_schema = body.get("inputSchema").cloned();
                let author = body
                    .get("author")
                    .and_then(|x| x.as_str())
                    .unwrap_or("engineer");

                match self
                    .registry
                    .propose_tool_update(s_name, t_name, new_desc, new_schema, author)
                {
                    Ok(diff) => {
                        let changes: Vec<JsonValue> = diff
                            .changes_summary
                            .iter()
                            .map(|c| JsonValue::from(c.as_str()))
                            .collect();
                        self.json_response(
                            200,
                            json!({
                                "diffId": diff.diff_id,
                                "changes": JsonValue::Array(changes),
                                "proposedVersion": diff.proposed_version as i64,
                            }),
                        )
                    }
                    Err(e) => self.json_response(400, json!({"error": e})),
                }
            }
            "/api/diffs/approve" => {
                let diff_id = body.get("diffId").and_then(|x| x.as_str()).unwrap_or("");
                let approver = body
                    .get("approver")
                    .and_then(|x| x.as_str())
                    .unwrap_or("service_owner");
                match self.registry.approve_diff(diff_id, approver) {
                    Ok(true) => {
                        self.cache.refresh_now();
                        self.event_bus.publish(
                            "tool.updated",
                            json!({
                                "diff_id": diff_id,
                                "approver": approver,
                                "action": "diff_approved"
                            }),
                        );
                        self.json_response(200, json!({"success": true}))
                    }
                    Ok(false) => self.json_response(
                        404,
                        json!({"error": "Diff not found or already approved", "success": false}),
                    ),
                    Err(e) if e.contains("CONFLICT") => {
                        self.json_response(409, json!({"error": e}))
                    }
                    Err(e) => self.json_response(400, json!({"error": e})),
                }
            }
            "/api/vfs/approve" => {
                let raw_tool = body
                    .get("tool_name")
                    .or_else(|| body.get("toolName"))
                    .or_else(|| body.get("tool_path"))
                    .or_else(|| body.get("toolPath"))
                    .or_else(|| body.get("tool"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                let tool_name = crate::extension::vfs_approval::normalize_vfs_tool_name(raw_tool);
                if tool_name.is_empty() {
                    return self.json_response(
                        400,
                        json!({"error": "Missing required 'tool_name' (or 'tool_path')"}),
                    );
                }
                let scope_label = if let Some(s) = body
                    .get("scope_label")
                    .or_else(|| body.get("scopeLabel"))
                    .or_else(|| body.get("scope"))
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if s == "fleet" {
                        "omni-fleet".to_string()
                    } else if s == "proxy" {
                        "omni-proxy".to_string()
                    } else if let Some(g) = s.strip_prefix("group:") {
                        format!("group-{g}")
                    } else if let Some(srv) = s.strip_prefix("service:") {
                        srv.to_string()
                    } else {
                        s.to_string()
                    }
                } else if let Some(g) = body
                    .get("group")
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    format!("group-{g}")
                } else if let Some(srv) = body
                    .get("service")
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    srv.to_string()
                } else if body.get("proxy").and_then(|x| x.as_bool()).unwrap_or(false) {
                    "omni-proxy".to_string()
                } else {
                    "omni-fleet".to_string()
                };
                let args = match body.get("arguments").or_else(|| body.get("args")) {
                    None | Some(JsonValue::Null) => JsonValue::object(),
                    Some(v) if v.is_object() => v.clone(),
                    Some(_) => {
                        return self.json_response(
                            400,
                            json!({"error": "Invalid 'arguments': must be a JSON object"}),
                        );
                    }
                };
                let ttl_sec = match body
                    .get("ttl_sec")
                    .or_else(|| body.get("ttlSec"))
                    .or_else(|| body.get("ttl"))
                {
                    None | Some(JsonValue::Null) => {
                        crate::extension::vfs_approval::DEFAULT_VFS_APPROVAL_TTL_SEC
                    }
                    Some(v) => match v.as_u64() {
                        Some(n) => n,
                        None => {
                            return self.json_response(
                                400,
                                json!({"error": "Invalid 'ttl_sec': must be a positive integer"}),
                            );
                        }
                    },
                };
                let subject = body
                    .get("subject")
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());

                let signer = crate::extension::vfs_approval::VfsApprovalSigner::from_env_or_config(
                    Some(&self.config.auth_secret),
                );
                match signer.issue(&scope_label, tool_name, &args, subject, ttl_sec) {
                    Ok(issued) => {
                        self.audit_store.record_invocation(
                            actor,
                            &issued.scope_label,
                            &issued.tool_name,
                            &json!({
                                "args_sha256": issued.args_sha256.clone(),
                                "subject": issued.subject.clone(),
                                "expires_at": issued.expires_at as i64,
                                "nonce": issued.nonce.clone(),
                                "ttl_sec": ttl_sec as i64
                            }),
                            "VFS_APPROVAL_ISSUED",
                            0,
                        );
                        self.json_response(
                            200,
                            json!({
                                "approval_token": issued.token.clone(),
                                "token": issued.token,
                                "scope": issued.scope_label,
                                "tool_name": issued.tool_name,
                                "args_sha256": issued.args_sha256,
                                "subject": issued.subject,
                                "expires_at": issued.expires_at as i64,
                                "ttl_sec": ttl_sec as i64,
                                "nonce": issued.nonce,
                                "approver": actor,
                            }),
                        )
                    }
                    Err(e) => self.json_response(400, json!({"error": e})),
                }
            }
            "/api/tools/rollback" => {
                let s_name = body
                    .get("serverName")
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                let t_name = body.get("toolName").and_then(|x| x.as_str()).unwrap_or("");
                let target_v = body
                    .get("targetVersion")
                    .and_then(|x| x.as_u64())
                    .unwrap_or(1) as u32;
                let ok = self.registry.rollback_tool(s_name, t_name, target_v);
                self.cache.refresh_now();
                self.gateway.semantic_cache.invalidate_service(s_name);
                if ok {
                    self.event_bus.publish(
                        "tool.updated",
                        json!({
                            "server_name": s_name,
                            "tool_name": t_name,
                            "target_version": target_v as i64,
                            "action": "rolled_back"
                        }),
                    );
                }
                self.json_response(200, json!({"success": ok}))
            }
            "/api/execute" => {
                if !self.is_authorized(headers) {
                    return self.unauthorized_response("/api/execute");
                }
                let srv = body
                    .get("server_name")
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                let tool = body.get("tool_name").and_then(|x| x.as_str()).unwrap_or("");
                let args = body
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(JsonValue::object);
                let req = crate::models::RPCRequest::new(
                    1,
                    "tools/call",
                    json!({"name": tool, "arguments": args}),
                );
                let resp = self.gateway.handle_request_with_trace(
                    srv,
                    &req,
                    actor,
                    Some(token),
                    traceparent,
                );
                self.json_response(200, resp.to_json())
            }
            "/api/codemode/eval" => {
                let code = body.get("code").and_then(|x| x.as_str()).unwrap_or("");
                let require_approval = body
                    .get("require_mutation_approval")
                    .and_then(|x| x.as_bool())
                    .unwrap_or(false);
                let mut limits = SandboxLimits::default();
                if let Some(max_ops) = body.get("max_operations").and_then(|x| x.as_u64()) {
                    limits.max_operations = max_ops.clamp(100, 500_000);
                }
                let out = self.gateway.execute_codemode(
                    code,
                    Some(limits),
                    require_approval,
                    actor,
                    Some(token),
                    traceparent,
                );
                if let Some(ref frame) = out.suspended_frame {
                    self.event_bus.publish(
                        "codemode.suspended",
                        json!({
                            "execution_id": frame.execution_id.clone(),
                            "pending_server": frame.pending_server.clone(),
                            "pending_tool": frame.pending_tool.clone(),
                            "caller_actor": frame.caller_actor.clone(),
                        }),
                    );
                }
                self.json_response(200, out.to_json())
            }
            "/api/codemode/resume" => {
                let execution_id = body
                    .get("execution_id")
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                let digest = body
                    .get("arguments_digest")
                    .or_else(|| body.get("pending_arguments_hash"))
                    .and_then(|x| x.as_str());
                let principal = self.authenticate(headers).unwrap_or(AuthPrincipal {
                    id: actor.to_string(),
                    role: AuthRole::Approver,
                });
                let approver = &principal.id;
                let out = self.gateway.resume_codemode(
                    execution_id,
                    approver,
                    None,
                    Some(token),
                    traceparent,
                    digest,
                );
                self.event_bus.publish(
                    "codemode.resumed",
                    json!({
                        "execution_id": execution_id,
                        "approver": approver.as_str(),
                        "status": out.status.clone(),
                    }),
                );
                self.json_response(200, out.to_json())
            }
            "/api/codemode/speculative_types" => {
                let intent = body.get("intent").and_then(|x| x.as_str()).unwrap_or("");
                let top_k = body.get("top_k").and_then(|x| x.as_u64()).unwrap_or(4) as usize;
                let threshold = body
                    .get("confidence_threshold")
                    .and_then(|x| x.as_f64())
                    .unwrap_or(0.82);
                let spec = self
                    .gateway
                    .generate_speculative_codemode_types(intent, top_k, threshold);
                self.json_response(200, spec.to_json())
            }
            "/api/codemode/simulate" => {
                let code = body.get("code").and_then(|x| x.as_str()).unwrap_or("");
                let cfg = FaultInjectionConfig::from_json(&body);
                let report = self
                    .gateway
                    .simulate_codemode(code, None, cfg, actor, Some(token));
                self.json_response(200, report.to_json())
            }
            "/api/groups" | "/api/v1/groups" => {
                let slug = body
                    .get("slug")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .trim();
                if slug.is_empty() {
                    return self.json_response(400, json!({"error": "Group 'slug' is required"}));
                }
                let mut entries = Vec::new();
                if let Some(entries_arr) = body.get("entries").and_then(|x| x.as_array()) {
                    for item in entries_arr {
                        if let Some(entry) = crate::models::ToolGroupEntry::from_json(item) {
                            entries.push(entry);
                        }
                    }
                }
                let group = crate::models::ToolGroupRecord::new(
                    slug,
                    body.get("display_name")
                        .and_then(|x| x.as_str())
                        .unwrap_or(slug),
                    body.get("description")
                        .and_then(|x| x.as_str())
                        .unwrap_or(""),
                    entries,
                );
                let saved = self.registry.save_tool_group(group);
                self.event_bus.publish(
                    "group.updated",
                    json!({"slug": saved.slug.clone(), "action": "saved"}),
                );
                self.json_response(200, json!({"group": saved.to_json()}))
            }
            "/api/wasm-hooks" => {
                #[cfg(not(feature = "sandbox-wasm"))]
                {
                    self.json_response(
                        501,
                        json!({"error": "Wasm policy hooks require the 'sandbox-wasm' Cargo feature"}),
                    )
                }
                #[cfg(feature = "sandbox-wasm")]
                {
                    let hook = match crate::data_plane::WasmPolicyHook::from_json(&body) {
                        Ok(h) => h,
                        Err(e) => return self.json_response(400, json!({"error": e})),
                    };
                    match self.registry.wasm_hooks.upsert(hook) {
                        Ok(saved) => {
                            self.event_bus.publish("wasm_hooks.saved", saved.to_json());
                            self.json_response(
                                200,
                                json!({"success": true, "hook": saved.to_json()}),
                            )
                        }
                        Err(e) => self.json_response(400, json!({"error": e})),
                    }
                }
            }
            "/api/skills/sources" => {
                let source = match crate::control_plane::SkillSyncSource::from_json(&body) {
                    Ok(s) => s,
                    Err(e) => return self.json_response(400, json!({"error": e})),
                };
                match self.skill_sync_sources.upsert(source) {
                    Ok(saved) => {
                        self.event_bus
                            .publish("skills.source_saved", saved.to_json());
                        let sync_now = body
                            .get("sync_now")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        if sync_now {
                            match crate::control_plane::sync_skill_source(
                                self,
                                &saved,
                                now_epoch_secs(),
                            ) {
                                Ok(outcome) => {
                                    let updated =
                                        self.skill_sync_sources.get(&saved.id).unwrap_or(saved);
                                    self.json_response(
                                        200,
                                        json!({
                                            "success": true,
                                            "source": updated.to_json(),
                                            "sync": outcome.to_json()
                                        }),
                                    )
                                }
                                Err(e) => self.json_response(
                                    502,
                                    json!({
                                        "success": false,
                                        "source": saved.to_json(),
                                        "error": e
                                    }),
                                ),
                            }
                        } else {
                            self.json_response(
                                200,
                                json!({"success": true, "source": saved.to_json()}),
                            )
                        }
                    }
                    Err(e) => self.json_response(400, json!({"error": e})),
                }
            }
            _ if path.starts_with("/api/skills/sources/") && path.ends_with("/sync") => {
                let id = path
                    .strip_prefix("/api/skills/sources/")
                    .and_then(|s| s.strip_suffix("/sync"))
                    .map(|s| percent_decode(s.trim()))
                    .unwrap_or_default();
                if id.is_empty() {
                    return self
                        .json_response(400, json!({"error": "Skill sync source id is required"}));
                }
                let Some(src) = self.skill_sync_sources.get(&id) else {
                    return self.json_response(
                        404,
                        json!({"error": format!("Skill sync source '{}' not found", id)}),
                    );
                };
                match crate::control_plane::sync_skill_source(self, &src, now_epoch_secs()) {
                    Ok(outcome) => {
                        self.json_response(200, json!({"success": true, "sync": outcome.to_json()}))
                    }
                    Err(e) => self.json_response(502, json!({"success": false, "error": e})),
                }
            }
            "/api/wasm-tools" => {
                let server_name = body
                    .get("server_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("wasm-plugins")
                    .trim();
                let tool_name = body
                    .get("tool_name")
                    .or_else(|| body.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                let description = body
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Native Wasm plugin tool");
                let wasm_b64 = body
                    .get("wasm_module_base64")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                if server_name.is_empty() || tool_name.is_empty() || wasm_b64.is_empty() {
                    return self.json_response(
                        400,
                        json!({"error": "Fields 'tool_name' and 'wasm_module_base64' are required"}),
                    );
                }
                #[cfg(feature = "sandbox-wasm")]
                if let Err(e) = crate::data_plane::codemode::decode_wasm_base64(wasm_b64) {
                    return self.json_response(
                        400,
                        json!({"error": format!("Invalid WebAssembly module payload: {}", e)}),
                    );
                }

                let input_schema = body
                    .get("input_schema")
                    .cloned()
                    .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
                let mut tool = ToolRecord::new(tool_name, description, input_schema);
                tool.protocol = ProtocolType::WasmPlugin;
                tool.status = ToolStatus::Enabled;
                tool.wasm_module_base64 = Some(wasm_b64.to_string());
                tool.is_mutation = body
                    .get("is_mutation")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                let mut srv = self.registry.get_server(server_name).unwrap_or_else(|| {
                    let mut s = ServerRecord::new(
                        server_name,
                        format!("{} (Wasm Plugins)", server_name),
                        "Zero-process WebAssembly plugin tools",
                        "platform",
                    );
                    s.protocol = ProtocolType::WasmPlugin;
                    s.status = ToolStatus::Enabled;
                    s
                });
                srv.status = ToolStatus::Enabled;
                srv.add_tool(tool.clone());
                self.registry.register_server(srv);
                self.cache.refresh_now();
                self.event_bus.publish(
                    "registry.wasm_tool_registered",
                    json!({"server_name": server_name, "tool_name": tool_name}),
                );
                self.json_response(
                    200,
                    json!({
                        "success": true,
                        "server_name": server_name,
                        "tool": tool.to_json()
                    }),
                )
            }
            _ if path.starts_with("/api/callbacks/") && path.ends_with("/respond") => {
                let cb_id = path
                    .strip_prefix("/api/callbacks/")
                    .and_then(|s| s.strip_suffix("/respond"))
                    .unwrap_or("")
                    .trim();
                let cb_id = percent_decode(cb_id);
                let approved = body
                    .get("approved")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let result_val = body.get("result").cloned();
                let err_msg = body.get("error").and_then(|v| v.as_str());
                match self
                    .upstream_manager
                    .callback_hub
                    .resolve_callback(&cb_id, approved, result_val, err_msg)
                {
                    Ok(resolved) => {
                        self.event_bus
                            .publish("mcp.callback_resolved", resolved.to_json());
                        self.json_response(
                            200,
                            json!({"success": true, "callback": resolved.to_json()}),
                        )
                    }
                    Err(e) => self.json_response(404, json!({"error": e})),
                }
            }
            "/api/import-config" => {
                let dry_run = body
                    .get("dry_run")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let cfg_root =
                    if let Some(raw_str) = body.get("config_json").and_then(|v| v.as_str()) {
                        match JsonValue::parse(raw_str) {
                            Ok(v) => v,
                            Err(e) => {
                                return self.json_response(
                                    400,
                                    json!({"error": format!("Invalid config JSON: {}", e)}),
                                );
                            }
                        }
                    } else {
                        body.clone()
                    };
                let Some(servers_obj) = cfg_root
                    .get("mcpServers")
                    .or_else(|| cfg_root.get("servers"))
                    .and_then(|v| v.as_object())
                else {
                    return self.json_response(
                        400,
                        json!({"error": "Expected 'mcpServers' (Claude/Cursor mcp.json) object"}),
                    );
                };

                let mut preview_items = Vec::new();
                let mut registered_count = 0usize;

                for (raw_slug, entry) in servers_obj {
                    let slug = raw_slug.trim();
                    if slug.is_empty() {
                        continue;
                    }
                    let server_name = if slug.starts_with("external-mcp:") {
                        slug.to_string()
                    } else {
                        format!("external-mcp:{}", slug)
                    };
                    let mut converted_secrets = Vec::new();
                    let transport = if let Some(url) = entry.get("url").and_then(|v| v.as_str()) {
                        if let Err(e) =
                            validate_url_static_ssrf(url, self.config.allow_loopback_upstream)
                        {
                            return self.json_response(403, json!({"error": e}));
                        }
                        let mut header_refs = BTreeMap::new();
                        if let Some(hdrs) = entry.get("headers").and_then(|v| v.as_object()) {
                            for (hk, hv) in hdrs {
                                if let Some(s) = hv.as_str() {
                                    if !s.starts_with("{env:")
                                        && !s.starts_with("{file:")
                                        && (is_secret_env_key(hk) || looks_like_plaintext_secret(s))
                                    {
                                        let env_name = format!(
                                            "OMNI_{}_{}",
                                            slug.to_ascii_uppercase().replace('-', "_"),
                                            hk.to_ascii_uppercase().replace('-', "_")
                                        );
                                        let ref_str = format!("{{env:{}}}", env_name);
                                        converted_secrets.push(json!({
                                            "key": hk.clone(),
                                            "converted_to": ref_str.clone()
                                        }));
                                        header_refs.insert(hk.clone(), ref_str);
                                    } else {
                                        header_refs.insert(hk.clone(), s.to_string());
                                    }
                                }
                            }
                        }
                        UpstreamTransportConfig::StreamableHttp {
                            url: url.to_string(),
                            bearer_ref: None,
                            header_refs,
                            session_mode: SessionMode::Stateful,
                        }
                    } else if let Some(cmd) = entry.get("command").and_then(|v| v.as_str()) {
                        let cmd_lc = cmd.trim().to_ascii_lowercase();
                        if cmd_lc == "cmd" || cmd_lc.ends_with("cmd.exe") {
                            return self.json_response(
                                403,
                                json!({"error": "Command injection guard: direct cmd.exe invocation is forbidden"}),
                            );
                        }
                        let args: Vec<String> = entry
                            .get("args")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|x| x.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let mut env_refs = BTreeMap::new();
                        if let Some(envs) = entry.get("env").and_then(|v| v.as_object()) {
                            for (ek, ev) in envs {
                                if let Some(s) = ev.as_str() {
                                    if !s.starts_with("{env:")
                                        && !s.starts_with("{file:")
                                        && (is_secret_env_key(ek) || looks_like_plaintext_secret(s))
                                    {
                                        let ref_str = format!("{{env:{}}}", ek);
                                        converted_secrets.push(json!({
                                            "key": ek.clone(),
                                            "converted_to": ref_str.clone()
                                        }));
                                        env_refs.insert(ek.clone(), ref_str);
                                    } else {
                                        env_refs.insert(ek.clone(), s.to_string());
                                    }
                                }
                            }
                        }
                        UpstreamTransportConfig::Stdio {
                            command: cmd.to_string(),
                            canonical_command: cmd.to_string(),
                            args,
                            env_refs,
                            cwd: entry.get("cwd").and_then(|v| v.as_str()).map(String::from),
                        }
                    } else {
                        continue;
                    };

                    if !dry_run {
                        let mut srv = ServerRecord::new(
                            &server_name,
                            slug,
                            format!("Imported from mcp.json ({})", slug),
                            "imported",
                        );
                        srv.protocol = ProtocolType::ExternalMcp;
                        srv.status = ToolStatus::Enabled;
                        srv.upstream_config = Some(transport.clone());
                        self.registry.register_server(srv);
                        registered_count += 1;
                    }

                    preview_items.push(json!({
                        "server_name": server_name,
                        "slug": slug,
                        "transport": transport.to_json(),
                        "converted_secrets": JsonValue::Array(converted_secrets),
                    }));
                }

                if !dry_run && registered_count > 0 {
                    self.cache.refresh_now();
                    self.event_bus.publish(
                        "registry.config_imported",
                        json!({"imported_count": registered_count as i64}),
                    );
                }

                self.json_response(
                    200,
                    json!({
                        "dry_run": dry_run,
                        "imported_count": registered_count as i64,
                        "servers": JsonValue::Array(preview_items),
                    }),
                )
            }
            "/api/skills" => {
                let mut record = match crate::models::SkillRecord::from_json(&body) {
                    Some(r) => r,
                    None => {
                        return self.json_response(
                            400,
                            json!({"error": "Invalid skill payload: 'slug' and 'files' (including SKILL.md) are required"}),
                        );
                    }
                };
                record.updated_at = now_epoch_secs();
                match self.registry.save_skill(record) {
                    Ok(saved) => {
                        self.event_bus.publish("skills.saved", saved.to_json());
                        self.json_response(200, saved.to_json())
                    }
                    Err(e) => self.json_response(400, json!({"error": e})),
                }
            }
            "/api/skills/sync-dir" => {
                let dir_str = body.get("dir").and_then(|v| v.as_str()).unwrap_or("");
                if dir_str.trim().is_empty() {
                    return self.json_response(400, json!({"error": "Missing 'dir' path"}));
                }
                let slug_override = body
                    .get("slug")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty());
                let group_slug = body
                    .get("group_slug")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                let server_scope = body
                    .get("server_scope")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                match self.skills.publish_from_dir(
                    std::path::Path::new(dir_str),
                    slug_override,
                    group_slug,
                    server_scope,
                ) {
                    Ok(saved) => {
                        self.event_bus.publish("skills.saved", saved.to_json());
                        self.json_response(200, saved.to_json())
                    }
                    Err(e) => self.json_response(400, json!({"error": e})),
                }
            }
            _ if path.starts_with("/api/tasks/") && path.ends_with("/cancel") => {
                let task_id = path
                    .strip_prefix("/api/tasks/")
                    .and_then(|s| s.strip_suffix("/cancel"))
                    .map(|s| percent_decode(s.trim()))
                    .unwrap_or_default();
                if task_id.is_empty() {
                    return self.json_response(400, json!({"error": "task_id is required"}));
                }
                match self.task_manager.cancel_task_scoped(&task_id, None, None) {
                    Ok(cancelled) => self.json_response(
                        200,
                        json!({"cancelled": true, "task": cancelled.to_json()}),
                    ),
                    Err(e) => self.json_response(404, json!({"error": e})),
                }
            }
            _ if path.starts_with("/api/tasks/") && path.ends_with("/respond") => {
                let task_id = path
                    .strip_prefix("/api/tasks/")
                    .and_then(|s| s.strip_suffix("/respond"))
                    .map(|s| percent_decode(s.trim()))
                    .unwrap_or_default();
                if task_id.is_empty() {
                    return self.json_response(400, json!({"error": "task_id is required"}));
                }
                let action = body
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("accept");
                let content = body
                    .get("content")
                    .cloned()
                    .unwrap_or_else(JsonValue::object);
                let rpc_req = crate::models::RPCRequest::new(
                    json!(1),
                    "tasks/update",
                    json!({
                        "taskId": task_id.clone(),
                        "inputResponses": [
                            {
                                "action": action,
                                "content": content
                            }
                        ]
                    }),
                );
                let rpc_resp = self.omni_mcp.handle_request(&rpc_req, actor, Some(token));
                if let Some(err) = rpc_resp.error {
                    self.json_response(400, json!({"error": err.message}))
                } else {
                    self.json_response(
                        200,
                        json!({"ok": true, "task_id": task_id, "action": action}),
                    )
                }
            }
            _ => self.json_response(404, json!({"error": "Endpoint not found"})),
        }
    }

    /// Handles streaming file uploads (`PUT/POST /api/v1/files/upload/:upload_id`) up to
    /// `OMNI_FILE_UPLOAD_MAX_BYTES` (64 MiB), authenticated by HMAC-signed upload token or Bearer auth.
    pub(crate) fn handle_file_upload(
        &self,
        raw_upload_id: &str,
        query: Option<&str>,
        headers: &HashMap<String, String>,
        body_bytes: &[u8],
    ) -> (u16, String, Vec<(String, String)>, Vec<u8>) {
        if !self.config.enable_file_uploads_extension {
            return self.json_response(
                404,
                json!({"error": "File uploads extension (OMNI_ENABLE_FILE_UPLOADS_EXTENSION) is disabled"}),
            );
        }
        let upload_id = percent_decode(raw_upload_id.trim());
        if upload_id.is_empty() {
            return self.json_response(400, json!({"error": "upload_id is required"}));
        }
        let qparams = parse_query_params(query);
        let token_ok = qparams
            .get("token")
            .map(|t| crate::storage::FileBlobStore::verify_token("upload", &upload_id, t))
            .unwrap_or(false);
        let actor = if token_ok {
            "signed-upload".to_string()
        } else {
            match self.authenticate(headers) {
                Ok(p) => p.id,
                Err(_) => {
                    return self.json_response(
                        401,
                        json!({"error": "Unauthorized: valid signed upload token or Bearer auth required"}),
                    );
                }
            }
        };

        let filename = qparams
            .get("filename")
            .cloned()
            .or_else(|| get_header(headers, "x-omni-filename").map(String::from))
            .unwrap_or_else(|| format!("{}.bin", upload_id));
        let mime_type = get_header(headers, "content-type")
            .map(|s| s.split(';').next().unwrap_or(s).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "application/octet-stream".to_string());

        match self
            .file_store
            .put_file(Some(upload_id), &filename, &mime_type, &actor, body_bytes)
        {
            Ok(rec) => {
                let dl_token = crate::storage::FileBlobStore::sign_token("download", &rec.file_id);
                let download_url = format!(
                    "{}/api/v1/files/download/{}?token={}",
                    self.config.public_base_url.trim_end_matches('/'),
                    rec.file_id,
                    dl_token
                );
                let mut out = rec.to_json();
                out.insert("download_url", download_url);
                out.insert("fileId", rec.file_id);
                self.json_response(200, out)
            }
            Err(e) => {
                let code = if e.contains("exceeds") || e.contains("limit") {
                    413
                } else {
                    500
                };
                self.json_response(code, json!({"error": e}))
            }
        }
    }
}
