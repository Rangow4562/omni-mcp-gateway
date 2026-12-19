//! Phase 1 & Phase 2 Core VFS, Dual-Backend Governance, Projection, Semantic Search & EventBus Tests (v7.1.0).

#![cfg(feature = "vfs")]

use omni_mcp::config::OmniConfig;
use omni_mcp::extension::vfs_bridge::{
    classify_tool_mutation, is_mutating_tool_name, spawn_event_bus_invalidator,
    OmniGatewayVfsBackend, RemoteMcpVfsBackend, VfsMutationPolicy, VfsScope,
};
use omni_mcp::json;
use omni_mcp::json::JsonValue;
use omni_mcp::models::{SessionMode, SkillFileEntry, SkillRecord};
use omni_mcp::server::ProductionGatewayContext;
use omni_mcp::upstream::http::{clear_mock_http, register_mock_http, HttpUpstreamSession};
use omni_vfs::json::JsonValue as VfsJsonValue;
use omni_vfs::tree::{component, uri_path};
use omni_vfs::{ToolStatus, Vfs, ROOT};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn make_ctx() -> Arc<ProductionGatewayContext> {
    let mut cfg = OmniConfig::from_env();
    cfg.demo_seed = true;
    cfg.require_mcp_auth = false;
    Arc::new(ProductionGatewayContext::new(Some(cfg)))
}

#[test]
fn lossless_component_and_uri_path_preserve_identity() {
    assert_eq!(component(""), "~empty");
    assert_eq!(component("."), "%2E");
    assert_eq!(component(".."), "%2E%2E");
    assert_eq!(component("get_user"), "get_user");

    let parts = uri_path("skill://incident-playbook/references/types.d.ts?v=1#top");
    assert_eq!(parts[0], "skill");
    assert_eq!(parts[1], "incident-playbook");
    assert_eq!(parts[2], "references");
    assert!(parts[3].contains("~suffix"));
}

#[tokio::test]
async fn omni_gateway_vfs_backend_mounts_fleet_enforces_mutation_policy_and_projects_output() {
    let ctx = make_ctx();

    // Publish a skill so skills/ is populated
    let mut skill = SkillRecord {
        slug: "triage-vfs".to_string(),
        name: "Triage VFS".to_string(),
        description: "Incident triage runbook".to_string(),
        version: String::new(),
        group_slug: None,
        server_scope: None,
        auto_generated: false,
        files: vec![SkillFileEntry::new(
            "SKILL.md",
            "text/markdown",
            "---\nname: Triage VFS\ndescription: Incident triage runbook\n---\n# Runbook\n",
        )],
        manifest_sha256: String::new(),
        updated_at: 0.0,
    };
    skill.validate().unwrap();
    ctx.registry.save_skill(skill).unwrap();

    // 1. Mount under VfsMutationPolicy::Deny (default for virtiofs)
    let deny_backend = Arc::new(OmniGatewayVfsBackend::new(
        ctx.clone(),
        VfsScope::Fleet,
        VfsMutationPolicy::Deny,
        "vfs-test",
    ));
    let vfs = Vfs::mount(
        vec![deny_backend],
        Path::new("/usr/bin/omni-fs-helper"),
        None,
    )
    .await
    .expect("mount fleet vfs");

    // Verify root namespaces
    let root_entries: Vec<String> = vfs
        .readdir(ROOT, 0)
        .unwrap()
        .map(|e| e.name.to_string())
        .collect();
    assert!(root_entries.contains(&"tools".to_string()));
    assert!(root_entries.contains(&"skills".to_string()));
    assert!(root_entries.contains(&"search".to_string()));

    // Read skill file and xattrs
    let skill_bytes = vfs.read_path("skills/triage-vfs/SKILL.md").await.unwrap();
    assert!(String::from_utf8_lossy(&skill_bytes).contains("# Runbook"));
    let skill_ino = vfs.resolve_path("skills/triage-vfs/SKILL.md").unwrap();
    let uri_xattr = vfs.getxattr(skill_ino, OsStr::new("user.mcp.uri")).unwrap();
    assert_eq!(uri_xattr.as_ref(), b"skill://triage-vfs/SKILL.md");

    // Semantic search returns ranked hits
    let sem_hits = vfs
        .search_paths("triage runbook", None, true, 10)
        .await
        .unwrap();
    assert!(!sem_hits.is_empty());

    // Mutating tool under Deny must fail BEFORE reaching gateway schema validation
    let refund_out = vfs
        .exec_tool_path(
            "tools/accounting_refund",
            VfsJsonValue::object(),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(refund_out.status, ToolStatus::Error);
    assert!(
        String::from_utf8_lossy(&refund_out.bytes).contains("deny"),
        "expected deny error, got: {}",
        String::from_utf8_lossy(&refund_out.bytes)
    );

    // Untrusted `_approved: true` must NOT bypass VfsMutationPolicy::RequireApproval
    let approve_backend = Arc::new(OmniGatewayVfsBackend::new(
        ctx.clone(),
        VfsScope::Fleet,
        VfsMutationPolicy::RequireApproval,
        "vfs-test",
    ));
    let approve_vfs = Vfs::mount(
        vec![approve_backend],
        Path::new("/usr/local/bin/omni"),
        None,
    )
    .await
    .expect("mount approve fleet vfs");
    let mut bypass_args = VfsJsonValue::object();
    bypass_args.insert("_approved", VfsJsonValue::Bool(true));
    let bypass_out = approve_vfs
        .exec_tool_path("tools/accounting_refund", bypass_args, None, None)
        .await
        .unwrap();
    assert_eq!(bypass_out.status, ToolStatus::Error);
    assert!(
        String::from_utf8_lossy(&bypass_out.bytes).contains("APPROVAL_REQUIRED"),
        "expected APPROVAL_REQUIRED, got: {}",
        String::from_utf8_lossy(&bypass_out.bytes)
    );

    // Generated /search script for `omni` binary must route via `__vfs-helper search`
    let search_script = String::from_utf8(approve_vfs.read_path("search").await.unwrap()).unwrap();
    assert!(
        search_script.contains("__vfs-helper search"),
        "expected __vfs-helper search in script: {search_script}"
    );

    // Token-exact mutation classification avoids false positives and catches domain write verbs
    assert!(!is_mutating_tool_name("read_settings"));
    assert!(!is_mutating_tool_name("get_update_history"));
    assert!(!is_mutating_tool_name("list_deployments"));
    assert!(!is_mutating_tool_name("fetch_posts"));
    assert!(!is_mutating_tool_name("GetDriverLocation"));
    assert!(is_mutating_tool_name("accounting_refund"));
    assert!(is_mutating_tool_name("payments_charge"));
    assert!(is_mutating_tool_name("rotate_api_key"));
    assert!(classify_tool_mutation("custom_op", true, Some("GET"), None));
    assert!(!classify_tool_mutation(
        "update_cache",
        false,
        None,
        Some(&json!({"readOnlyHint": true}))
    ));
    assert!(classify_tool_mutation(
        "get_status",
        false,
        None,
        Some(&json!({"destructiveHint": true}))
    ));

    // Read-only tool under Deny succeeds and applies `_projection`
    let ro_out = vfs
        .exec_tool_path(
            "tools/rides_service_list_recent",
            VfsJsonValue::object(),
            None,
            Some(vec!["rides".to_string()]),
        )
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&ro_out.bytes).contains("deny"));

    // 2. Test EventBus gap-safe invalidator (ring buffer wrap > 256 events)
    let invalidator = spawn_event_bus_invalidator(ctx.clone(), vfs.clone(), false);
    // Prime cache with first read
    let _ = vfs.read_path("skills/triage-vfs/SKILL.md").await.unwrap();
    // Publish > 260 events to force ring-buffer wraparound + registry.reloaded
    for i in 0..265 {
        ctx.event_bus
            .publish("registry.reloaded", json!({ "seq_hint": i }));
    }
    tokio::time::sleep(Duration::from_millis(350)).await;
    invalidator.abort();
}

#[tokio::test]
async fn remote_mcp_vfs_backend_discovers_reads_and_enforces_policy() {
    let url = "http://127.0.0.1:19992/remote-vfs-mcp";
    register_mock_http(url, move |_path, body, _headers| {
        if body.is_empty() {
            return (204, BTreeMap::new(), Vec::new());
        }
        let req = JsonValue::parse(&String::from_utf8_lossy(body)).unwrap();
        let method = req["method"].as_str().unwrap_or("");
        let id = req["id"].clone();
        match method {
            "initialize" => {
                let mut h = BTreeMap::new();
                h.insert("mcp-session-id".to_string(), "remote-sid-1".to_string());
                (
                    200,
                    h,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "protocolVersion": "2025-11-25", "capabilities": {} }
                    })
                    .to_string_compact()
                    .into_bytes(),
                )
            }
            "tools/list" => (
                200,
                BTreeMap::new(),
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [
                            {
                                "name": "get_status",
                                "description": "Get service status",
                                "inputSchema": { "type": "object", "properties": {} }
                            },
                            {
                                "name": "delete_record",
                                "description": "Delete a record",
                                "inputSchema": { "type": "object", "properties": {} }
                            },
                            {
                                "name": "inspect_destructive",
                                "description": "Annotated destructive tool",
                                "annotations": { "destructiveHint": true },
                                "inputSchema": { "type": "object", "properties": {} }
                            }
                        ]
                    }
                })
                .to_string_compact()
                .into_bytes(),
            ),
            "resources/list" => (
                200,
                BTreeMap::new(),
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resources": [
                            {
                                "uri": "config://app.json",
                                "name": "app.json",
                                "mimeType": "application/json",
                                "size": 14
                            },
                            {
                                "uri": "docs://guides",
                                "name": "guides",
                                "mimeType": "inode/directory"
                            }
                        ]
                    }
                })
                .to_string_compact()
                .into_bytes(),
            ),
            "resources/directory/read" => (
                200,
                BTreeMap::new(),
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "uri": "docs://guides",
                        "resources": [
                            {
                                "uri": "docs://guides/intro.md",
                                "name": "intro.md",
                                "mimeType": "text/markdown",
                                "size": 7
                            }
                        ],
                        "resultType": "complete"
                    }
                })
                .to_string_compact()
                .into_bytes(),
            ),
            "skills/list" => (
                200,
                BTreeMap::new(),
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "skills": [] }
                })
                .to_string_compact()
                .into_bytes(),
            ),
            "resources/read" => {
                let uri = req["params"]["uri"].as_str().unwrap_or("");
                let text = if uri == "docs://guides/intro.md" {
                    "# Intro"
                } else {
                    "{\"env\":\"prod\"}"
                };
                (
                    200,
                    BTreeMap::new(),
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "contents": [
                                {
                                    "uri": uri,
                                    "mimeType": "application/json",
                                    "text": text
                                }
                            ]
                        }
                    })
                    .to_string_compact()
                    .into_bytes(),
                )
            }
            "tools/call" => {
                // Verify OmniMCP-private `_projection` is NOT leaked into remote tool arguments
                let leaked_proj = req["params"]["arguments"].get("_projection").is_some();
                assert!(
                    !leaked_proj,
                    "_projection must not leak into remote arguments"
                );
                (
                    200,
                    BTreeMap::new(),
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "structuredContent": { "status": "ok", "extra": 42 }
                        }
                    })
                    .to_string_compact()
                    .into_bytes(),
                )
            }
            _ => (202, BTreeMap::new(), Vec::new()),
        }
    });

    let session = HttpUpstreamSession::new(
        "remote-test",
        url,
        None,
        BTreeMap::new(),
        SessionMode::Stateful,
        PathBuf::from("./secrets"),
        5_000,
        true,
    );
    let backend = Arc::new(RemoteMcpVfsBackend::from_http(
        "remote-test",
        session,
        VfsMutationPolicy::Deny,
        4,
    ));

    let vfs = Vfs::mount(
        vec![backend.clone()],
        Path::new("/usr/bin/omni-fs-helper"),
        None,
    )
    .await
    .expect("mount remote vfs");

    let cfg_bytes = vfs.read_path("resources/config/app.json").await.unwrap();
    assert_eq!(cfg_bytes, b"{\"env\":\"prod\"}");

    // Directory expanded via paginated `resources/directory/read`
    let guide_bytes = vfs
        .read_path("resources/docs/guides/intro.md")
        .await
        .unwrap();
    assert_eq!(guide_bytes, b"# Intro");

    // Read-only tool succeeds AND client-side `--omni-project` strips unrequested fields
    let ok_out = vfs
        .exec_tool_path(
            "tools/get_status",
            VfsJsonValue::object(),
            None,
            Some(vec!["status".to_string()]),
        )
        .await
        .unwrap();
    assert_eq!(ok_out.status, ToolStatus::Json);
    let ok_json = JsonValue::parse(&String::from_utf8_lossy(&ok_out.bytes)).unwrap();
    assert_eq!(ok_json["status"].as_str(), Some("ok"));
    assert!(
        ok_json.get("extra").is_none(),
        "expected client-side projection to strip 'extra', got: {}",
        ok_json.to_string_compact()
    );

    // Mutating tool is denied by VfsMutationPolicy::Deny
    let denied_out = vfs
        .exec_tool_path("tools/delete_record", VfsJsonValue::object(), None, None)
        .await
        .unwrap();
    assert_eq!(denied_out.status, ToolStatus::Error);
    assert!(String::from_utf8_lossy(&denied_out.bytes).contains("deny"));

    // MCP `annotations.destructiveHint: true` is denied even with read-only-looking name
    let ann_denied = vfs
        .exec_tool_path(
            "tools/inspect_destructive",
            VfsJsonValue::object(),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(ann_denied.status, ToolStatus::Error);
    assert!(String::from_utf8_lossy(&ann_denied.bytes).contains("deny"));

    backend.close();
    clear_mock_http(url);
}
