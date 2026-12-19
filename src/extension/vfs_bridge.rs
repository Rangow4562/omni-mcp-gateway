//! OmniMCP <-> `omni-vfs` Dual-Backend Governance Bridge (v7.1.0).
//!
//! Provides two `omni_vfs::backend::VfsBackend` implementations:
//! 1. `OmniGatewayVfsBackend` — zero-hop in-process bridge backed by `ProductionGatewayContext`,
//!    enforcing `VfsScope`, `VfsMutationPolicy`, `_projection`, `SemanticIndex` RRF search,
//!    and gap-safe `EventBus` cache invalidation.
//! 2. `RemoteMcpVfsBackend` — remote Streamable HTTP (`HttpUpstreamSession`) and local stdio
//!    (`StdioUpstreamSession`) bridge wrapped in bounded `tokio::task::spawn_blocking`.

use crate::control_plane::{SkillAccessScope, SkillEngine};
use crate::data_plane::projection::ResponseProjectionEngine;
use crate::data_plane::semantic_index::{rank_hybrid_rrf, HybridDocument};
pub use crate::extension::vfs_approval::{
    canonical_args_sha256, IssuedVfsApproval, VerifiedVfsApproval, VfsApprovalReplayCache,
    VfsApprovalSigner, VFS_APPROVAL_REPLAY_CACHE_MAX,
};
use crate::json::JsonValue;
use crate::models::{RPCRequest, ToolRecord, ToolStatus as OmniToolStatus};
use crate::server::ProductionGatewayContext;
use crate::upstream::http::HttpUpstreamSession;
use crate::upstream::stdio::StdioUpstreamSession;
use omni_vfs::backend::{
    BoxFuture, CatalogSnapshot, ResourcePayload, SkillEntry, ToolCallRequest, VfsBackend,
};
use omni_vfs::json::JsonValue as VfsJsonValue;
use omni_vfs::{ToolOutput, ToolStatus, Vfs};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::Semaphore;

/// Prometheus metrics for the OmniMCP VFS subsystem (`omni_vfs_*`).
#[derive(Default)]
pub struct OmniVfsMetrics {
    pub mounts_active: AtomicU64,
    pub reads_total: AtomicU64,
    pub tool_execs_total: AtomicU64,
    pub mutation_denials_total: AtomicU64,
    pub cache_invalidations_total: AtomicU64,
    pub catalog_reloads_total: AtomicU64,
    pub remote_requests_total: AtomicU64,
}

static GLOBAL_VFS_METRICS: OnceLock<OmniVfsMetrics> = OnceLock::new();

pub fn global_vfs_metrics() -> &'static OmniVfsMetrics {
    GLOBAL_VFS_METRICS.get_or_init(OmniVfsMetrics::default)
}

impl OmniVfsMetrics {
    pub fn prometheus_lines(&self) -> String {
        format!(
            "# HELP omni_vfs_mounts_active Active VFS mounts\n\
             # TYPE omni_vfs_mounts_active gauge\n\
             omni_vfs_mounts_active {}\n\
             # HELP omni_vfs_reads_total Total VFS resource reads served\n\
             # TYPE omni_vfs_reads_total counter\n\
             omni_vfs_reads_total {}\n\
             # HELP omni_vfs_tool_execs_total Total VFS tool executions\n\
             # TYPE omni_vfs_tool_execs_total counter\n\
             omni_vfs_tool_execs_total {}\n\
             # HELP omni_vfs_mutation_denials_total Total VFS tool calls blocked by VfsMutationPolicy\n\
             # TYPE omni_vfs_mutation_denials_total counter\n\
             omni_vfs_mutation_denials_total {}\n\
             # HELP omni_vfs_cache_invalidations_total Total VFS cache invalidations triggered by EventBus\n\
             # TYPE omni_vfs_cache_invalidations_total counter\n\
             omni_vfs_cache_invalidations_total {}\n\
             # HELP omni_vfs_catalog_reloads_total Total VFS catalog tree reloads completed\n\
             # TYPE omni_vfs_catalog_reloads_total counter\n\
             omni_vfs_catalog_reloads_total {}\n\
             # HELP omni_vfs_remote_requests_total Total remote upstream VFS RPCs\n\
             # TYPE omni_vfs_remote_requests_total counter\n\
             omni_vfs_remote_requests_total {}\n",
            self.mounts_active.load(Ordering::Relaxed),
            self.reads_total.load(Ordering::Relaxed),
            self.tool_execs_total.load(Ordering::Relaxed),
            self.mutation_denials_total.load(Ordering::Relaxed),
            self.cache_invalidations_total.load(Ordering::Relaxed),
            self.catalog_reloads_total.load(Ordering::Relaxed),
            self.remote_requests_total.load(Ordering::Relaxed),
        )
    }
}

/// Namespace scope exposed by an `OmniGatewayVfsBackend`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VfsScope {
    Fleet,
    ToolGroup(String),
    Service(String),
    OmniProxy,
}

impl VfsScope {
    pub fn label(&self) -> String {
        match self {
            Self::Fleet => "omni-fleet".to_string(),
            Self::ToolGroup(slug) => format!("group-{slug}"),
            Self::Service(name) => name.clone(),
            Self::OmniProxy => "omni-proxy".to_string(),
        }
    }
}

/// Governance policy for mutating/write tool invocations via the VFS surface.
///
/// Defaults:
/// - `omni virtiofs` -> `Deny`
/// - local `omni mount` / `omni fs exec` -> `RequireApproval`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VfsMutationPolicy {
    Deny,
    RequireApproval,
    Allow,
}

impl VfsMutationPolicy {
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "deny" | "block" | "read-only" | "readonly" => Ok(Self::Deny),
            "approve" | "require-approval" | "require_approval" | "hitl" => {
                Ok(Self::RequireApproval)
            }
            "allow" | "permissive" => Ok(Self::Allow),
            other => Err(format!(
                "Invalid VFS mutation policy '{}'; expected deny|approve|allow",
                other
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::RequireApproval => "require-approval",
            Self::Allow => "allow",
        }
    }

    pub fn resolve(cli_override: Option<&str>, default_policy: Self) -> Result<Self, String> {
        if let Some(raw) = cli_override {
            return Self::parse_str(raw);
        }
        if let Ok(env_val) = std::env::var("OMNI_VFS_MUTATION_POLICY") {
            if !env_val.trim().is_empty() {
                return Self::parse_str(&env_val);
            }
        }
        Ok(default_policy)
    }
}

fn tokenize_tool_name(tool_name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut prev_is_lower_or_digit = false;
    for ch in tool_name.chars() {
        if matches!(ch, '_' | '-' | '.' | '/' | ':' | ' ') {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            prev_is_lower_or_digit = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_is_lower_or_digit && !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
        cur.push(ch.to_ascii_lowercase());
        prev_is_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Token-exact, camelCase-aware classifier for mutating/destructive tool names.
///
/// Avoids false positives on read-only names like `read_settings`, `list_deployments`,
/// `get_update_history`, or `fetch_posts`, while catching domain write verbs like `refund`,
/// `charge`, `void`, `ban`, `rotate`, `purge`, `migrate`, etc.
pub fn is_mutating_tool_name(tool_name: &str) -> bool {
    const READ_ONLY_LEADING: &[&str] = &[
        "get",
        "list",
        "read",
        "fetch",
        "describe",
        "search",
        "find",
        "query",
        "lookup",
        "inspect",
        "show",
        "check",
        "count",
        "stat",
        "head",
        "ping",
        "health",
        "status",
        "view",
        "export",
        "preview",
        "validate",
        "verify",
        "estimate",
        "calculate",
    ];
    const MUTATING_TOKENS: &[&str] = &[
        "create", "delete", "remove", "drop", "update", "write", "put", "post", "patch", "set",
        "insert", "upsert", "exec", "execute", "run", "deploy", "restart", "kill", "stop", "start",
        "revoke", "approve", "cancel", "mutate", "modify", "send", "publish", "transfer", "charge",
        "refund", "void", "ban", "mint", "issue", "purge", "reset", "rotate", "grant", "scale",
        "migrate", "submit", "apply", "trigger", "disable", "enable", "archive", "restore", "pay",
        "withdraw", "deposit", "commit", "rollback",
    ];
    let tokens = tokenize_tool_name(tool_name);
    if tokens.is_empty() {
        return false;
    }
    if READ_ONLY_LEADING.contains(&tokens[0].as_str()) {
        return false;
    }
    tokens.iter().any(|t| MUTATING_TOKENS.contains(&t.as_str()))
}

/// Metadata-first mutation classifier combining `ToolRecord.is_mutation`, MCP `annotations`
/// (`destructiveHint` / `readOnlyHint`), HTTP method, and token-exact name fallback.
pub fn classify_tool_mutation(
    tool_name: &str,
    is_mutation_flag: bool,
    http_method: Option<&str>,
    annotations: Option<&JsonValue>,
) -> bool {
    if is_mutation_flag {
        return true;
    }
    if let Some(ann) = annotations {
        if ann.get("destructiveHint").and_then(|v| v.as_bool()) == Some(true) {
            return true;
        }
        if ann.get("readOnlyHint").and_then(|v| v.as_bool()) == Some(true) {
            return false;
        }
    }
    if let Some(method) = http_method {
        match method.trim().to_ascii_uppercase().as_str() {
            "POST" | "PUT" | "PATCH" | "DELETE" => return true,
            "GET" | "HEAD" | "OPTIONS" => return false,
            _ => {}
        }
    }
    is_mutating_tool_name(tool_name)
}

fn annotation_mutation_hint(tool_json: &JsonValue) -> Option<bool> {
    let ann = tool_json.get("annotations")?;
    if ann.get("destructiveHint").and_then(|v| v.as_bool()) == Some(true) {
        return Some(true);
    }
    if ann.get("readOnlyHint").and_then(|v| v.as_bool()) == Some(true) {
        return Some(false);
    }
    None
}

pub fn to_vfs_json(val: &JsonValue) -> VfsJsonValue {
    match val {
        JsonValue::Null => VfsJsonValue::Null,
        JsonValue::Bool(b) => VfsJsonValue::Bool(*b),
        JsonValue::Int(i) => VfsJsonValue::Int(*i),
        JsonValue::Float(f) => VfsJsonValue::Float(*f),
        JsonValue::Str(s) => VfsJsonValue::Str(s.clone()),
        JsonValue::Array(arr) => VfsJsonValue::Array(arr.iter().map(to_vfs_json).collect()),
        JsonValue::Object(entries) => VfsJsonValue::Object(
            entries
                .iter()
                .map(|(k, v)| (k.clone(), to_vfs_json(v)))
                .collect(),
        ),
    }
}

pub fn from_vfs_json(val: &VfsJsonValue) -> JsonValue {
    match val {
        VfsJsonValue::Null => JsonValue::Null,
        VfsJsonValue::Bool(b) => JsonValue::Bool(*b),
        VfsJsonValue::Int(i) => JsonValue::Int(*i),
        VfsJsonValue::Float(f) => JsonValue::Float(*f),
        VfsJsonValue::Str(s) => JsonValue::Str(s.clone()),
        VfsJsonValue::Array(arr) => JsonValue::Array(arr.iter().map(from_vfs_json).collect()),
        VfsJsonValue::Object(entries) => JsonValue::Object(
            entries
                .iter()
                .map(|(k, v)| (k.clone(), from_vfs_json(v)))
                .collect(),
        ),
    }
}

/// In-process VFS backend bound directly to `ProductionGatewayContext`.
pub struct OmniGatewayVfsBackend {
    ctx: Arc<ProductionGatewayContext>,
    scope: VfsScope,
    label: String,
    mutation_policy: VfsMutationPolicy,
    actor: String,
    approval_signer: VfsApprovalSigner,
    approval_replay_cache: Arc<VfsApprovalReplayCache>,
}

impl OmniGatewayVfsBackend {
    pub fn new(
        ctx: Arc<ProductionGatewayContext>,
        scope: VfsScope,
        mutation_policy: VfsMutationPolicy,
        actor: impl Into<String>,
    ) -> Self {
        let label = scope.label();
        let approval_signer = VfsApprovalSigner::from_env_or_config(Some(&ctx.config.auth_secret));
        Self {
            ctx,
            scope,
            label,
            mutation_policy,
            actor: actor.into(),
            approval_signer,
            approval_replay_cache: Arc::new(VfsApprovalReplayCache::default()),
        }
    }

    pub fn with_approval_signer(mut self, signer: VfsApprovalSigner) -> Self {
        self.approval_signer = signer;
        self
    }

    pub fn mutation_policy(&self) -> VfsMutationPolicy {
        self.mutation_policy
    }

    fn skill_scope(&self) -> SkillAccessScope {
        match &self.scope {
            VfsScope::Fleet | VfsScope::OmniProxy => SkillAccessScope::default(),
            VfsScope::ToolGroup(slug) => SkillAccessScope {
                group_slug: Some(slug.clone()),
                server_scope: None,
            },
            VfsScope::Service(srv) => SkillAccessScope {
                group_slug: None,
                server_scope: Some(srv.clone()),
            },
        }
    }

    fn check_mutation_policy(
        &self,
        tool_name: &str,
        tool_record: Option<&ToolRecord>,
        args: &JsonValue,
    ) -> Result<(), String> {
        let is_mutating = if let Some(rec) = tool_record {
            classify_tool_mutation(
                &rec.name,
                rec.is_mutation,
                rec.http_method.as_deref(),
                rec.metadata.get("annotations"),
            )
        } else {
            is_mutating_tool_name(tool_name)
        };
        if !is_mutating {
            return Ok(());
        }
        match self.mutation_policy {
            VfsMutationPolicy::Allow => Ok(()),
            VfsMutationPolicy::Deny => {
                global_vfs_metrics()
                    .mutation_denials_total
                    .fetch_add(1, Ordering::Relaxed);
                let msg = format!(
                    "VFS mutation policy 'deny' blocked mutating tool '{}'. Override with --mutation-policy allow or OMNI_VFS_MUTATION_POLICY.",
                    tool_name
                );
                self.ctx.audit_store.record_invocation(
                    &self.actor,
                    &self.label,
                    tool_name,
                    &json!({
                        "args_sha256": canonical_args_sha256(args),
                        "policy": "deny",
                        "reason": msg.clone()
                    }),
                    "VFS_APPROVAL_DENIED",
                    0,
                );
                Err(msg)
            }
            VfsMutationPolicy::RequireApproval => {
                let token_opt = args
                    .get("_approval_token")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let Some(token) = token_opt else {
                    global_vfs_metrics()
                        .mutation_denials_total
                        .fetch_add(1, Ordering::Relaxed);
                    let msg = format!(
                        "APPROVAL_REQUIRED: VFS mutation policy 'require-approval' requires a cryptographically signed approval token before executing mutating tool '{}' (obtain via `omni fs approve` or `POST /api/v1/vfs/approve`, or override --mutation-policy allow).",
                        tool_name
                    );
                    self.ctx.audit_store.record_invocation(
                        &self.actor,
                        &self.label,
                        tool_name,
                        &json!({
                            "args_sha256": canonical_args_sha256(args),
                            "policy": "require-approval",
                            "reason": "missing_token"
                        }),
                        "VFS_APPROVAL_DENIED",
                        0,
                    );
                    return Err(msg);
                };

                match self.approval_signer.verify(
                    token,
                    &self.label,
                    tool_name,
                    args,
                    Some(&self.actor),
                    &self.approval_replay_cache,
                ) {
                    Ok(verified) => {
                        self.ctx.audit_store.record_invocation(
                            &self.actor,
                            &self.label,
                            tool_name,
                            &json!({
                                "args_sha256": verified.args_sha256,
                                "subject": verified.subject,
                                "nonce": verified.nonce,
                                "expires_at": verified.expires_at as i64
                            }),
                            "VFS_APPROVAL_VERIFIED",
                            0,
                        );
                        Ok(())
                    }
                    Err(reason) => {
                        global_vfs_metrics()
                            .mutation_denials_total
                            .fetch_add(1, Ordering::Relaxed);
                        self.ctx.audit_store.record_invocation(
                            &self.actor,
                            &self.label,
                            tool_name,
                            &json!({
                                "args_sha256": canonical_args_sha256(args),
                                "policy": "require-approval",
                                "reason": reason.clone()
                            }),
                            "VFS_APPROVAL_DENIED",
                            0,
                        );
                        Err(reason)
                    }
                }
            }
        }
    }

    fn resolve_tool_record(&self, tool_name: &str) -> Option<ToolRecord> {
        match &self.scope {
            VfsScope::OmniProxy => None,
            VfsScope::Service(srv_name) => self
                .ctx
                .cache
                .get_server_arc(srv_name)
                .and_then(|srv| srv.tools.get(tool_name).cloned()),
            VfsScope::ToolGroup(slug) => {
                let group = self.ctx.registry.get_tool_group(slug)?;
                for entry in &group.entries {
                    if let Some(srv) = self.ctx.cache.get_server_arc(&entry.server_name) {
                        for (t_name, tool) in &srv.tools {
                            if let Some(ref only_tool) = entry.tool_name {
                                if only_tool != t_name {
                                    continue;
                                }
                            }
                            if format!("{}_{}", entry.server_name, t_name) == tool_name {
                                return Some(tool.clone());
                            }
                        }
                    }
                }
                None
            }
            VfsScope::Fleet => {
                for srv in self.ctx.cache.list_servers() {
                    let prefix = format!("{}_", srv.name);
                    if let Some(t_name) = tool_name.strip_prefix(&prefix) {
                        if let Some(tool) = srv.tools.get(t_name) {
                            return Some(tool.clone());
                        }
                    }
                }
                None
            }
        }
    }

    fn discover_sync(&self) -> Result<CatalogSnapshot, String> {
        let mut tools = Vec::new();
        let mut resources = Vec::new();
        let mut skills = Vec::new();

        match &self.scope {
            VfsScope::OmniProxy => {
                let req = RPCRequest::new(1i64, "tools/list", JsonValue::object());
                let resp = self.ctx.omni_mcp.handle_request(&req, &self.actor, None);
                if let Some(arr) = resp
                    .result
                    .as_ref()
                    .and_then(|r| r.get("tools"))
                    .and_then(|t| t.as_array())
                {
                    for t in arr {
                        tools.push(to_vfs_json(t));
                    }
                }
            }
            VfsScope::ToolGroup(slug) => {
                let group = self
                    .ctx
                    .registry
                    .get_tool_group(slug)
                    .ok_or_else(|| format!("Tool group '{}' not found", slug))?;
                let mut seen_servers = std::collections::HashSet::new();
                for entry in &group.entries {
                    if let Some(srv) = self.ctx.cache.get_server_arc(&entry.server_name) {
                        for (t_name, tool) in &srv.tools {
                            if tool.status != OmniToolStatus::Enabled {
                                continue;
                            }
                            if let Some(ref only_tool) = entry.tool_name {
                                if only_tool != t_name {
                                    continue;
                                }
                            }
                            let exposed = format!("{}_{}", entry.server_name, t_name);
                            tools.push(to_vfs_json(&json!({
                                "name": exposed,
                                "description": tool.description.clone(),
                                "inputSchema": tool.input_schema.clone()
                            })));
                        }
                        if seen_servers.insert(entry.server_name.clone()) {
                            for res in &srv.external_resources {
                                resources.push(to_vfs_json(&json!({
                                    "uri": format!("ext://{}/{}", srv.name, res.uri),
                                    "name": res.name.clone(),
                                    "description": res.description.clone().unwrap_or_default(),
                                    "mimeType": res.mime_type.clone().unwrap_or_else(|| "application/json".to_string())
                                })));
                            }
                        }
                    }
                }
            }
            VfsScope::Service(srv_name) => {
                let srv = self
                    .ctx
                    .cache
                    .get_server_arc(srv_name)
                    .ok_or_else(|| format!("Service '{}' not found", srv_name))?;
                for (t_name, tool) in &srv.tools {
                    if tool.status != OmniToolStatus::Enabled {
                        continue;
                    }
                    tools.push(to_vfs_json(&json!({
                        "name": t_name.clone(),
                        "description": tool.description.clone(),
                        "inputSchema": tool.input_schema.clone()
                    })));
                }
                for res in &srv.external_resources {
                    resources.push(to_vfs_json(&json!({
                        "uri": format!("ext://{}/{}", srv.name, res.uri),
                        "name": res.name.clone(),
                        "description": res.description.clone().unwrap_or_default(),
                        "mimeType": res.mime_type.clone().unwrap_or_else(|| "application/json".to_string())
                    })));
                }
            }
            VfsScope::Fleet => {
                for srv in self.ctx.cache.list_servers() {
                    for (t_name, tool) in &srv.tools {
                        if tool.status != OmniToolStatus::Enabled {
                            continue;
                        }
                        let exposed = format!("{}_{}", srv.name, t_name);
                        tools.push(to_vfs_json(&json!({
                            "name": exposed,
                            "description": tool.description.clone(),
                            "inputSchema": tool.input_schema.clone()
                        })));
                    }
                    for res in &srv.external_resources {
                        resources.push(to_vfs_json(&json!({
                            "uri": format!("ext://{}/{}", srv.name, res.uri),
                            "name": res.name.clone(),
                            "description": res.description.clone().unwrap_or_default(),
                            "mimeType": res.mime_type.clone().unwrap_or_else(|| "application/json".to_string())
                        })));
                    }
                }
            }
        }

        let skill_scope = self.skill_scope();
        for skill in self.ctx.skills.list_skills(&skill_scope) {
            let summary = SkillEngine::to_mcp_summary(&skill);
            let uri = summary
                .get("uri")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let frontmatter = summary.get("frontmatter").map(to_vfs_json);
            let res_list = summary
                .get("resources")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().map(to_vfs_json).collect())
                .unwrap_or_default();
            skills.push(SkillEntry {
                uri,
                frontmatter,
                resources: res_list,
            });
        }

        Ok(CatalogSnapshot {
            tools,
            resources,
            skills,
        })
    }

    fn read_resource_sync(&self, uri: &str) -> Result<ResourcePayload, String> {
        global_vfs_metrics()
            .reads_total
            .fetch_add(1, Ordering::Relaxed);
        if uri.starts_with("skill://") {
            let scope = self.skill_scope();
            let (_, entry) = self.ctx.skills.read_skill_file(uri, &scope)?;
            let bytes = entry.raw_bytes()?;
            return Ok(ResourcePayload {
                bytes,
                mime: Some(entry.mime_type),
                ttl: Some(Duration::from_secs(30)),
            });
        }
        let req = RPCRequest::new(1i64, "resources/read", json!({ "uri": uri }));
        let (group_slug, srv_scope) = match &self.scope {
            VfsScope::ToolGroup(g) => (Some(g.as_str()), None),
            VfsScope::Service(s) => (None, Some(s.as_str())),
            _ => (None, None),
        };
        let resp =
            self.ctx
                .omni_mcp
                .handle_request_scoped(&req, &self.actor, None, group_slug, srv_scope);
        if let Some(err) = resp.error {
            return Err(format!("MCP error {}: {}", err.code, err.message));
        }
        decode_mcp_resource_result(resp.result.as_ref().unwrap_or(&JsonValue::Null))
    }

    fn call_tool_sync(&self, req: ToolCallRequest) -> Result<ToolOutput, String> {
        global_vfs_metrics()
            .tool_execs_total
            .fetch_add(1, Ordering::Relaxed);
        let mut args = from_vfs_json(&req.arguments);
        if !args.is_object() {
            args = JsonValue::object();
        }
        let tool_record = self.resolve_tool_record(&req.name);
        self.check_mutation_policy(&req.name, tool_record.as_ref(), &args)?;
        // Strip OmniMCP-private governance tokens before forwarding to downstream tools
        // so strict JSON schemas (`additionalProperties: false`) never reject them.
        args.remove("_approval_token");
        if let Some(fields) = req.projection {
            args.insert(
                "_projection",
                JsonValue::Array(fields.into_iter().map(JsonValue::from).collect()),
            );
        }

        let rpc_resp_json = match &self.scope {
            VfsScope::OmniProxy => {
                let rpc = RPCRequest::new(
                    1i64,
                    "tools/call",
                    json!({ "name": req.name, "arguments": args }),
                );
                self.ctx
                    .omni_mcp
                    .handle_request(&rpc, &self.actor, None)
                    .to_json()
            }
            VfsScope::ToolGroup(slug) => {
                let group = self
                    .ctx
                    .registry
                    .get_tool_group(slug)
                    .ok_or_else(|| format!("Tool group '{}' not found", slug))?;
                let rpc_val = json!({
                    "jsonrpc": "2.0",
                    "id": 1i64,
                    "method": "tools/call",
                    "params": { "name": req.name, "arguments": args }
                });
                self.ctx
                    .handle_group_rpc(&group, &rpc_val, &self.actor, None, None)
                    .ok_or_else(|| "Empty group RPC response".to_string())?
            }
            VfsScope::Service(srv_name) => {
                let rpc = RPCRequest::new(
                    1i64,
                    "tools/call",
                    json!({ "name": req.name, "arguments": args }),
                );
                self.ctx
                    .gateway
                    .handle_request(srv_name, &rpc, &self.actor, None)
                    .to_json()
            }
            VfsScope::Fleet => {
                let mut matched: Option<(String, String)> = None;
                for srv in self.ctx.cache.list_servers() {
                    let prefix = format!("{}_", srv.name);
                    if let Some(t_name) = req.name.strip_prefix(&prefix) {
                        if srv.tools.contains_key(t_name) {
                            matched = Some((srv.name.clone(), t_name.to_string()));
                            break;
                        }
                    }
                }
                let (srv_name, t_name) =
                    matched.ok_or_else(|| format!("Tool '{}' not found in fleet", req.name))?;
                let rpc = RPCRequest::new(
                    1i64,
                    "tools/call",
                    json!({ "name": t_name, "arguments": args }),
                );
                self.ctx
                    .gateway
                    .handle_request(&srv_name, &rpc, &self.actor, None)
                    .to_json()
            }
        };

        if let Some(err) = rpc_resp_json.get("error") {
            return Ok(ToolOutput {
                bytes: json!({ "error": err.clone() })
                    .to_string_compact()
                    .into_bytes(),
                status: ToolStatus::Error,
            });
        }
        let result = rpc_resp_json
            .get("result")
            .cloned()
            .unwrap_or_else(JsonValue::object);
        Ok(format_mcp_tool_result(&result))
    }

    fn semantic_search_sync(&self, query: &str, limit: usize) -> Result<Vec<String>, String> {
        let catalog = self.discover_sync()?;
        let mut docs = Vec::new();
        for t in &catalog.tools {
            if let Some(name) = t.get("name").and_then(|v| v.as_str()) {
                let desc = t.get("description").and_then(|v| v.as_str()).unwrap_or("");
                let path = format!("tools/{}", omni_vfs::tree::component(name));
                docs.push(HybridDocument {
                    id: path,
                    text: format!("{name} {desc}"),
                    bm25_score: if format!("{name} {desc}")
                        .to_ascii_lowercase()
                        .contains(&query.to_ascii_lowercase())
                    {
                        1.0
                    } else {
                        0.0
                    },
                });
            }
        }
        for s in &catalog.skills {
            let name = s
                .frontmatter
                .as_ref()
                .and_then(|fm| fm.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or(&s.uri);
            let desc = s
                .frontmatter
                .as_ref()
                .and_then(|fm| fm.get("description"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let slug_path = s
                .uri
                .strip_prefix("skill://")
                .map(|r| format!("skills/{r}"))
                .unwrap_or_else(|| format!("skills/{}", omni_vfs::tree::component(&s.uri)));
            docs.push(HybridDocument {
                id: slug_path,
                text: format!("{name} {desc}"),
                bm25_score: if format!("{name} {desc}")
                    .to_ascii_lowercase()
                    .contains(&query.to_ascii_lowercase())
                {
                    1.0
                } else {
                    0.0
                },
            });
        }
        let ranked = rank_hybrid_rrf(query, &docs, 1.0, 1.0, 0.05, None);
        Ok(ranked.into_iter().take(limit).map(|r| r.id).collect())
    }
}

impl VfsBackend for OmniGatewayVfsBackend {
    fn server_name(&self) -> &str {
        &self.label
    }

    fn discover_catalog(&self) -> BoxFuture<'_, Result<CatalogSnapshot, String>> {
        let res = self.discover_sync();
        Box::pin(async move { res })
    }

    fn read_resource<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<ResourcePayload, String>> {
        let res = self.read_resource_sync(uri);
        Box::pin(async move { res })
    }

    fn call_tool(&self, req: ToolCallRequest) -> BoxFuture<'_, Result<ToolOutput, String>> {
        let res = self.call_tool_sync(req);
        Box::pin(async move { res })
    }

    fn semantic_search<'a>(
        &'a self,
        query: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<String>, String>> {
        let res = self.semantic_search_sync(query, limit);
        Box::pin(async move { res })
    }
}

fn is_catalog_mutation_event(event_type: &str) -> bool {
    matches!(
        event_type,
        "skills.saved"
            | "skills.updated"
            | "skills.deleted"
            | "server.updated"
            | "tool.updated"
            | "registry.reloaded"
            | "registry.wasm_tool_registered"
            | "registry.config_imported"
            | "group.updated"
    )
}

/// Spawns a background task that watches `ctx.event_bus` (0ms broadcast wakeups + gap-safe
/// ring-buffer fallback) and performs cache invalidation and, when `watch_catalog` is enabled,
/// debounced live catalog tree reloads (`Vfs::reload()`) on all catalog mutation events.
pub fn spawn_event_bus_invalidator(
    ctx: Arc<ProductionGatewayContext>,
    vfs: Arc<Vfs>,
    watch_catalog: bool,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        use tokio::sync::broadcast::error::RecvError;

        const DEBOUNCE: Duration = Duration::from_millis(100);
        let mut rx = ctx.event_bus.subscribe();
        let mut last_seq = ctx.event_bus.latest_seq();
        let mut reload_pending = false;
        let debounce_sleep = tokio::time::sleep(Duration::from_secs(86_400));
        tokio::pin!(debounce_sleep);

        let handle_event = |ev: &crate::server::GatewayEvent, reload_flag: &mut bool| {
            if is_catalog_mutation_event(&ev.event_type) {
                if let Some(uri) = ev.payload.get("uri").and_then(|v| v.as_str()) {
                    vfs.invalidate_uri(uri);
                } else {
                    vfs.clear_all_caches();
                }
                global_vfs_metrics()
                    .cache_invalidations_total
                    .fetch_add(1, Ordering::Relaxed);
                if watch_catalog {
                    *reload_flag = true;
                }
            } else if ev.event_type == "resource.updated" {
                if let Some(uri) = ev.payload.get("uri").and_then(|v| v.as_str()) {
                    vfs.invalidate_uri(uri);
                } else {
                    vfs.clear_all_caches();
                }
                global_vfs_metrics()
                    .cache_invalidations_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        };

        loop {
            tokio::select! {
                _ = &mut debounce_sleep, if reload_pending => {
                    reload_pending = false;
                    if vfs.reload().await.is_ok() {
                        global_vfs_metrics()
                            .catalog_reloads_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                recv = rx.recv() => {
                    let mut should_arm = false;
                    match recv {
                        Ok(ev) => {
                            if ev.seq <= last_seq {
                                continue;
                            }
                            if ev.seq > last_seq.saturating_add(1) {
                                // Drain any intermediate events or handle ring-buffer wrap.
                                let missed = ctx.event_bus.since(last_seq);
                                if missed.first().map(|f| f.seq > last_seq.saturating_add(1)).unwrap_or(true) {
                                    vfs.clear_all_caches();
                                    global_vfs_metrics()
                                        .cache_invalidations_total
                                        .fetch_add(1, Ordering::Relaxed);
                                    if watch_catalog {
                                        should_arm = true;
                                    }
                                }
                                for m in missed {
                                    last_seq = m.seq;
                                    handle_event(&m, &mut should_arm);
                                }
                            } else {
                                last_seq = ev.seq;
                                handle_event(&ev, &mut should_arm);
                            }
                        }
                        Err(RecvError::Lagged(_)) => {
                            vfs.clear_all_caches();
                            global_vfs_metrics()
                                .cache_invalidations_total
                                .fetch_add(1, Ordering::Relaxed);
                            if watch_catalog {
                                should_arm = true;
                            }
                            for ev in ctx.event_bus.since(last_seq) {
                                last_seq = ev.seq;
                                handle_event(&ev, &mut should_arm);
                            }
                        }
                        Err(RecvError::Closed) => break,
                    }
                    if should_arm {
                        reload_pending = true;
                        debounce_sleep.as_mut().reset(tokio::time::Instant::now() + DEBOUNCE);
                    }
                }
            }
        }
    })
}

async fn fetch_remote_catalog_digest(session: &HttpUpstreamSession) -> Result<[u8; 32], String> {
    let mut tools = session.fetch_raw_tools_async().await?;
    let mut resources = session.fetch_raw_resources_async().await?;
    let mut skills = session.fetch_skills_async().await?;
    // Sort canonically so non-deterministic server HashMap ordering never triggers spurious reloads.
    tools.sort_by_cached_key(|v| v.to_string_compact());
    resources.sort_by_cached_key(|v| v.to_string_compact());
    skills.sort_by_cached_key(|v| v.to_string_compact());
    let canonical = json!({
        "tools": JsonValue::Array(tools),
        "resources": JsonValue::Array(resources),
        "skills": JsonValue::Array(skills),
    })
    .to_string_compact();
    Ok(crate::storage::sha256(canonical.as_bytes()))
}

/// Spawns a background watcher for remote HTTP VFS mounts (`--watch-catalog --url <url>`).
///
/// Prefers MCP `2026-07-28` `POST subscriptions/listen` SSE push streaming with `Last-Event-ID`
/// resume, and falls back seamlessly to SHA-256-deduped polling at `poll_interval` when the
/// remote server does not advertise or accept SSE subscription push.
pub fn spawn_remote_catalog_watcher(
    session: Arc<HttpUpstreamSession>,
    vfs: Arc<Vfs>,
    poll_interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let effective_interval = poll_interval.max(Duration::from_millis(100));
        let mut last_event_id: Option<String> = None;
        let mut last_digest: Option<[u8; 32]> = fetch_remote_catalog_digest(&session).await.ok();

        loop {
            // 1. Primary path: live MCP 2026-07-28 SSE push stream
            if let Ok(mut sse) = session
                .open_subscription_stream_async(last_event_id.as_deref())
                .await
            {
                let mut reload_pending = false;
                let debounce = tokio::time::sleep(Duration::from_secs(86_400));
                tokio::pin!(debounce);
                loop {
                    tokio::select! {
                        _ = &mut debounce, if reload_pending => {
                            reload_pending = false;
                            if vfs.reload().await.is_ok() {
                                global_vfs_metrics()
                                    .catalog_reloads_total
                                    .fetch_add(1, Ordering::Relaxed);
                                if let Ok(d) = fetch_remote_catalog_digest(&session).await {
                                    last_digest = Some(d);
                                }
                            }
                        }
                        ev_res = sse.next_event() => {
                            match ev_res {
                                Ok(Some(frame)) => {
                                    if let Some(id) = frame.id {
                                        last_event_id = Some(id);
                                    }
                                    if let Ok(msg) = JsonValue::parse(&frame.data) {
                                        let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
                                        match method {
                                            "notifications/resources/updated" => {
                                                if let Some(uri) = msg
                                                    .get("params")
                                                    .and_then(|p| p.get("uri"))
                                                    .and_then(|v| v.as_str())
                                                {
                                                    vfs.invalidate_uri(uri);
                                                    global_vfs_metrics()
                                                        .cache_invalidations_total
                                                        .fetch_add(1, Ordering::Relaxed);
                                                    if uri.starts_with("skill://") {
                                                        reload_pending = true;
                                                        debounce.as_mut().reset(
                                                            tokio::time::Instant::now()
                                                                + Duration::from_millis(100),
                                                        );
                                                    }
                                                }
                                            }
                                            "notifications/tools/list_changed"
                                            | "notifications/resources/list_changed"
                                            | "notifications/prompts/list_changed" => {
                                                vfs.clear_all_caches();
                                                global_vfs_metrics()
                                                    .cache_invalidations_total
                                                    .fetch_add(1, Ordering::Relaxed);
                                                reload_pending = true;
                                                debounce.as_mut().reset(
                                                    tokio::time::Instant::now()
                                                        + Duration::from_millis(100),
                                                );
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                Ok(None) | Err(_) => {
                                    if reload_pending && vfs.reload().await.is_ok() {
                                        global_vfs_metrics()
                                            .catalog_reloads_total
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            // 2. Fallback path: SHA-256-deduped polling interval
            tokio::time::sleep(effective_interval).await;
            if let Ok(digest) = fetch_remote_catalog_digest(&session).await {
                if last_digest != Some(digest) {
                    last_digest = Some(digest);
                    if vfs.reload().await.is_ok() {
                        global_vfs_metrics()
                            .catalog_reloads_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    })
}

/// Remote MCP transport backing `RemoteMcpVfsBackend`.
pub enum RemoteMcpTransport {
    Http(Arc<HttpUpstreamSession>),
    Stdio(Arc<StdioUpstreamSession>),
}

/// Remote VFS backend wrapping hardened `HttpUpstreamSession` or `StdioUpstreamSession`
/// inside bounded `tokio::task::spawn_blocking` (zero `rmcp`, zero OpenSSL).
pub struct RemoteMcpVfsBackend {
    name: String,
    transport: Arc<RemoteMcpTransport>,
    concurrency: Arc<Semaphore>,
    mutation_policy: VfsMutationPolicy,
    tool_annotations: Arc<Mutex<HashMap<String, Option<bool>>>>,
    approval_signer: VfsApprovalSigner,
    approval_replay_cache: Arc<VfsApprovalReplayCache>,
    actor: Option<String>,
}

impl RemoteMcpVfsBackend {
    pub fn from_http(
        name: impl Into<String>,
        session: HttpUpstreamSession,
        mutation_policy: VfsMutationPolicy,
        max_inflight: usize,
    ) -> Self {
        Self {
            name: name.into(),
            transport: Arc::new(RemoteMcpTransport::Http(Arc::new(session))),
            concurrency: Arc::new(Semaphore::new(max_inflight.max(1))),
            mutation_policy,
            tool_annotations: Arc::new(Mutex::new(HashMap::new())),
            approval_signer: VfsApprovalSigner::from_env(),
            approval_replay_cache: Arc::new(VfsApprovalReplayCache::default()),
            actor: None,
        }
    }

    pub fn from_stdio(
        name: impl Into<String>,
        session: StdioUpstreamSession,
        mutation_policy: VfsMutationPolicy,
        max_inflight: usize,
    ) -> Self {
        Self {
            name: name.into(),
            transport: Arc::new(RemoteMcpTransport::Stdio(Arc::new(session))),
            concurrency: Arc::new(Semaphore::new(max_inflight.max(1))),
            mutation_policy,
            tool_annotations: Arc::new(Mutex::new(HashMap::new())),
            approval_signer: VfsApprovalSigner::from_env(),
            approval_replay_cache: Arc::new(VfsApprovalReplayCache::default()),
            actor: None,
        }
    }

    pub fn with_approval_signer(mut self, signer: VfsApprovalSigner) -> Self {
        self.approval_signer = signer;
        self
    }

    pub fn with_actor(mut self, actor: impl Into<String>) -> Self {
        self.actor = Some(actor.into());
        self
    }

    /// Returns the underlying `HttpUpstreamSession` when backed by Streamable HTTP.
    pub fn http_session(&self) -> Option<Arc<HttpUpstreamSession>> {
        match self.transport.as_ref() {
            RemoteMcpTransport::Http(h) => Some(h.clone()),
            RemoteMcpTransport::Stdio(_) => None,
        }
    }

    /// Gracefully closes the underlying remote session (`HTTP DELETE` or stdio shutdown).
    pub fn close(&self) {
        match self.transport.as_ref() {
            RemoteMcpTransport::Http(h) => {
                let _ = h.close_session();
            }
            RemoteMcpTransport::Stdio(s) => {
                s.shutdown();
            }
        }
    }
}

impl VfsBackend for RemoteMcpVfsBackend {
    fn server_name(&self) -> &str {
        &self.name
    }

    fn discover_catalog(&self) -> BoxFuture<'_, Result<CatalogSnapshot, String>> {
        let transport = self.transport.clone();
        let sem = self.concurrency.clone();
        let tool_annotations = self.tool_annotations.clone();
        Box::pin(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| "VFS remote semaphore closed".to_string())?;
            global_vfs_metrics()
                .remote_requests_total
                .fetch_add(1, Ordering::Relaxed);
            match transport.as_ref() {
                RemoteMcpTransport::Http(http) => {
                    let raw_tools = http.fetch_raw_tools_async().await?;
                    {
                        let mut ann_map = tool_annotations.lock().unwrap();
                        for t in &raw_tools {
                            if let Some(name) = t.get("name").and_then(|v| v.as_str()) {
                                ann_map.insert(name.to_string(), annotation_mutation_hint(t));
                            }
                        }
                    }
                    let raw_resources = expand_http_directories_async(
                        http,
                        http.fetch_raw_resources_async().await?,
                    )
                    .await;
                    let raw_skills = http.fetch_skills_async().await?;
                    let mut skills = Vec::new();
                    for sk in raw_skills {
                        let uri = sk
                            .get("uri")
                            .or_else(|| sk.get("entryUri"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let frontmatter = sk.get("frontmatter").map(to_vfs_json);
                        let initial_resources: Vec<JsonValue> = sk
                            .get("resources")
                            .and_then(|v| v.as_array())
                            .cloned()
                            .unwrap_or_default();
                        let expanded_resources =
                            expand_http_directories_async(http, initial_resources).await;
                        let resources = expanded_resources.iter().map(to_vfs_json).collect();
                        skills.push(SkillEntry {
                            uri,
                            frontmatter,
                            resources,
                        });
                    }
                    Ok(CatalogSnapshot {
                        tools: raw_tools.iter().map(to_vfs_json).collect(),
                        resources: raw_resources.iter().map(to_vfs_json).collect(),
                        skills,
                    })
                }
                RemoteMcpTransport::Stdio(stdio) => {
                    let stdio = stdio.clone();
                    tokio::task::spawn_blocking(move || {
                        let tools_res = stdio.call_rpc("tools/list", JsonValue::object())?;
                        let raw_tools = tools_res
                            .get("tools")
                            .and_then(|v| v.as_array())
                            .cloned()
                            .unwrap_or_default();
                        {
                            let mut ann_map = tool_annotations.lock().unwrap();
                            for t in &raw_tools {
                                if let Some(name) = t.get("name").and_then(|v| v.as_str()) {
                                    ann_map.insert(name.to_string(), annotation_mutation_hint(t));
                                }
                            }
                        }
                        let tools = raw_tools.iter().map(to_vfs_json).collect();
                        let resources = stdio
                            .call_rpc("resources/list", JsonValue::object())
                            .ok()
                            .and_then(|r| {
                                r.get("resources")
                                    .and_then(|v| v.as_array())
                                    .map(|a| a.iter().map(to_vfs_json).collect())
                            })
                            .unwrap_or_default();
                        let mut skills = Vec::new();
                        if let Ok(sk_res) = stdio.call_rpc("skills/list", JsonValue::object()) {
                            if let Some(arr) = sk_res.get("skills").and_then(|v| v.as_array()) {
                                for sk in arr {
                                    let uri = sk
                                        .get("uri")
                                        .or_else(|| sk.get("entryUri"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_string();
                                    let frontmatter = sk.get("frontmatter").map(to_vfs_json);
                                    let sk_resources = sk
                                        .get("resources")
                                        .and_then(|v| v.as_array())
                                        .map(|a| a.iter().map(to_vfs_json).collect())
                                        .unwrap_or_default();
                                    skills.push(SkillEntry {
                                        uri,
                                        frontmatter,
                                        resources: sk_resources,
                                    });
                                }
                            }
                        }
                        Ok(CatalogSnapshot {
                            tools,
                            resources,
                            skills,
                        })
                    })
                    .await
                    .map_err(|e| format!("spawn_blocking join error: {e}"))?
                }
            }
        })
    }

    fn read_resource<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<ResourcePayload, String>> {
        let transport = self.transport.clone();
        let sem = self.concurrency.clone();
        let uri_owned = uri.to_string();
        Box::pin(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| "VFS remote semaphore closed".to_string())?;
            global_vfs_metrics()
                .reads_total
                .fetch_add(1, Ordering::Relaxed);
            global_vfs_metrics()
                .remote_requests_total
                .fetch_add(1, Ordering::Relaxed);
            match transport.as_ref() {
                RemoteMcpTransport::Http(http) => {
                    let res = http.read_resource_async(&uri_owned).await?;
                    decode_mcp_resource_result(&res)
                }
                RemoteMcpTransport::Stdio(stdio) => {
                    let stdio = stdio.clone();
                    tokio::task::spawn_blocking(move || {
                        let res = stdio.call_rpc("resources/read", json!({ "uri": uri_owned }))?;
                        decode_mcp_resource_result(&res)
                    })
                    .await
                    .map_err(|e| format!("spawn_blocking join error: {e}"))?
                }
            }
        })
    }

    fn call_tool(&self, req: ToolCallRequest) -> BoxFuture<'_, Result<ToolOutput, String>> {
        let transport = self.transport.clone();
        let sem = self.concurrency.clone();
        let policy = self.mutation_policy;
        let tool_annotations = self.tool_annotations.clone();
        let scope_label = self.name.clone();
        let approval_signer = self.approval_signer.clone();
        let replay_cache = self.approval_replay_cache.clone();
        let expected_actor = self.actor.clone();
        Box::pin(async move {
            let mut args = from_vfs_json(&req.arguments);
            if !args.is_object() {
                args = JsonValue::object();
            }
            let is_mutating = {
                let ann_hint = tool_annotations
                    .lock()
                    .unwrap()
                    .get(&req.name)
                    .copied()
                    .flatten();
                ann_hint.unwrap_or_else(|| is_mutating_tool_name(&req.name))
            };
            if is_mutating {
                match policy {
                    VfsMutationPolicy::Allow => {}
                    VfsMutationPolicy::Deny => {
                        global_vfs_metrics()
                            .mutation_denials_total
                            .fetch_add(1, Ordering::Relaxed);
                        return Err(format!(
                            "VFS mutation policy 'deny' blocked remote mutating tool '{}'",
                            req.name
                        ));
                    }
                    VfsMutationPolicy::RequireApproval => {
                        let token_opt = args
                            .get("_approval_token")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        let Some(token) = token_opt else {
                            global_vfs_metrics()
                                .mutation_denials_total
                                .fetch_add(1, Ordering::Relaxed);
                            return Err(format!(
                                "APPROVAL_REQUIRED: VFS mutation policy 'require-approval' blocked remote mutating tool '{}' (obtain a signed _approval_token via `omni fs approve` or `POST /api/v1/vfs/approve`)",
                                req.name
                            ));
                        };
                        if let Err(reason) = approval_signer.verify(
                            token,
                            &scope_label,
                            &req.name,
                            &args,
                            expected_actor.as_deref(),
                            &replay_cache,
                        ) {
                            global_vfs_metrics()
                                .mutation_denials_total
                                .fetch_add(1, Ordering::Relaxed);
                            return Err(reason);
                        }
                    }
                }
            }
            // Strip OmniMCP-private governance tokens before forwarding to remote MCP servers
            // so strict upstream JSON schemas (`additionalProperties: false`) never reject them.
            args.remove("_approval_token");
            let projection = req.projection;
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| "VFS remote semaphore closed".to_string())?;
            global_vfs_metrics()
                .tool_execs_total
                .fetch_add(1, Ordering::Relaxed);
            global_vfs_metrics()
                .remote_requests_total
                .fetch_add(1, Ordering::Relaxed);
            let tool_name = req.name;
            let timeout_ms = req.timeout.map(|d| d.as_millis() as u64);
            let res = match transport.as_ref() {
                RemoteMcpTransport::Http(http) => {
                    http.call_tool_no_reinit_with_timeout_async(&tool_name, &args, timeout_ms)
                        .await?
                }
                RemoteMcpTransport::Stdio(stdio) => {
                    let stdio = stdio.clone();
                    tokio::task::spawn_blocking(move || {
                        stdio.call_tool_with_timeout(&tool_name, &args, timeout_ms)
                    })
                    .await
                    .map_err(|e| format!("spawn_blocking join error: {e}"))??
                }
            };
            let mut out = format_mcp_tool_result(&res);
            if let Some(fields) = projection {
                if out.status == ToolStatus::Json {
                    if let Ok(parsed) = JsonValue::parse(&String::from_utf8_lossy(&out.bytes)) {
                        let projected =
                            ResponseProjectionEngine::apply_projection(&parsed, Some(&fields));
                        out.bytes = projected.to_string_compact().into_bytes();
                    }
                }
            }
            Ok(out)
        })
    }
}

/// Expands `inode/directory` entries returned by remote MCP servers via native async paginated
/// `resources/directory/read`, bounded against cycles and runaway trees.
async fn expand_http_directories_async(
    http: &HttpUpstreamSession,
    initial: Vec<JsonValue>,
) -> Vec<JsonValue> {
    const MAX_DIR_EXPANSIONS: usize = 64;
    let mut out = Vec::with_capacity(initial.len());
    let mut queue: VecDeque<String> = VecDeque::new();
    let mut visited: HashSet<String> = HashSet::new();

    for item in initial {
        let is_dir = item.get("mimeType").and_then(|v| v.as_str()) == Some("inode/directory");
        if is_dir {
            if let Some(uri) = item.get("uri").and_then(|v| v.as_str()) {
                if visited.insert(uri.to_string()) {
                    queue.push_back(uri.to_string());
                }
            }
        }
        out.push(item);
    }

    let mut expansions = 0usize;
    while let Some(dir_uri) = queue.pop_front() {
        if expansions >= MAX_DIR_EXPANSIONS {
            break;
        }
        expansions += 1;
        if let Ok(children) = http.read_resource_directory_async(&dir_uri).await {
            for child in children {
                let is_dir =
                    child.get("mimeType").and_then(|v| v.as_str()) == Some("inode/directory");
                if is_dir {
                    if let Some(uri) = child.get("uri").and_then(|v| v.as_str()) {
                        if visited.insert(uri.to_string()) {
                            queue.push_back(uri.to_string());
                        }
                    }
                }
                out.push(child);
            }
        }
    }
    out
}

fn decode_mcp_resource_result(result: &JsonValue) -> Result<ResourcePayload, String> {
    let contents = result
        .get("contents")
        .and_then(|c| c.as_array())
        .and_then(|arr| arr.first())
        .ok_or_else(|| "MCP resources/read returned empty contents".to_string())?;
    let mime = contents
        .get("mimeType")
        .and_then(|v| v.as_str())
        .map(String::from);
    if let Some(text) = contents.get("text").and_then(|v| v.as_str()) {
        return Ok(ResourcePayload {
            bytes: text.as_bytes().to_vec(),
            mime,
            ttl: Some(Duration::from_secs(30)),
        });
    }
    if let Some(blob) = contents.get("blob").and_then(|v| v.as_str()) {
        let bytes = crate::models::decode_base64_standard(blob)?;
        return Ok(ResourcePayload {
            bytes,
            mime,
            ttl: Some(Duration::from_secs(30)),
        });
    }
    Ok(ResourcePayload {
        bytes: Vec::new(),
        mime,
        ttl: Some(Duration::from_secs(30)),
    })
}

fn format_mcp_tool_result(result: &JsonValue) -> ToolOutput {
    let is_error = result
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if is_error {
        return ToolOutput {
            bytes: result.to_string_compact().into_bytes(),
            status: ToolStatus::Error,
        };
    }
    if let Some(sc) = result.get("structuredContent") {
        if !sc.is_null() {
            return ToolOutput {
                bytes: sc.to_string_compact().into_bytes(),
                status: ToolStatus::Json,
            };
        }
    }
    if let Some(arr) = result.get("content").and_then(|c| c.as_array()) {
        if arr.len() == 1 {
            if let Some(text) = arr[0].get("text").and_then(|v| v.as_str()) {
                if let Ok(parsed) = JsonValue::parse(text) {
                    return ToolOutput {
                        bytes: parsed.to_string_compact().into_bytes(),
                        status: ToolStatus::Json,
                    };
                }
                return ToolOutput {
                    bytes: JsonValue::from(text).to_string_compact().into_bytes(),
                    status: ToolStatus::Text,
                };
            }
        }
    }
    ToolOutput {
        bytes: result.to_string_compact().into_bytes(),
        status: ToolStatus::Json,
    }
}
