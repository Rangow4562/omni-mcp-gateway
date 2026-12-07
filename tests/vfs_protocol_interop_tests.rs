//! Phase 0 & Phase 2/3 VFS Protocol Interoperability & Wire Reconciliation Tests (v7.1.0).

use omni_mcp::config::OmniConfig;
use omni_mcp::control_plane::{SkillAccessScope, SkillEngine};
use omni_mcp::json;
use omni_mcp::json::JsonValue;
use omni_mcp::models::{
    build_server_capabilities, CapabilityScope, SessionMode, SkillFileEntry, SkillRecord,
    ToolGroupEntry, ToolGroupRecord, LATEST_MCP_PROTOCOL_VERSION,
};
use omni_mcp::server::ProductionGatewayContext;
use omni_mcp::upstream::http::{clear_mock_http, register_mock_http, HttpUpstreamSession};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

fn make_ctx(require_mcp_auth: bool) -> ProductionGatewayContext {
    let mut cfg = OmniConfig::from_env();
    cfg.require_mcp_auth = require_mcp_auth;
    cfg.demo_seed = true;
    ProductionGatewayContext::new(Some(cfg))
}

#[test]
fn skill_summary_and_directory_read_emit_mcpfs_compatible_metadata() {
    let ctx = make_ctx(false);
    let mut skill = SkillRecord {
        slug: "vfs-interop-skill".to_string(),
        name: "VFS Interop Skill".to_string(),
        description: "Skill for VFS protocol interop testing".to_string(),
        version: String::new(),
        group_slug: None,
        server_scope: None,
        auto_generated: false,
        files: vec![
            SkillFileEntry::new(
                "SKILL.md",
                "text/markdown",
                "---\nname: VFS Interop Skill\ndescription: Skill for VFS protocol interop testing\n---\n# Body\n",
            ),
            SkillFileEntry::new("references/guide.txt", "text/plain", "guide content"),
        ],
        manifest_sha256: String::new(),
        updated_at: 0.0,
    };
    skill.validate().expect("valid skill");
    ctx.registry.save_skill(skill.clone()).expect("save skill");

    let summary = SkillEngine::to_mcp_summary(&skill);
    assert_eq!(
        summary["uri"].as_str(),
        Some("skill://vfs-interop-skill/SKILL.md")
    );
    assert_eq!(
        summary["frontmatter"]["name"].as_str(),
        Some("VFS Interop Skill")
    );
    assert_eq!(
        summary["frontmatter"]["description"].as_str(),
        Some("Skill for VFS protocol interop testing")
    );
    let resources = summary["resources"].as_array().expect("resources array");
    assert_eq!(resources.len(), 2);
    assert!(resources[0]["digest"]
        .as_str()
        .unwrap_or("")
        .starts_with("sha256:"));
    assert!(resources[0]["size"].as_i64().unwrap_or(0) > 0);
    // Legacy fields preserved
    assert_eq!(summary["slug"].as_str(), Some("vfs-interop-skill"));
    assert_eq!(summary["fileCount"].as_i64(), Some(2));

    // Directory read includes inode/directory + size + digest
    let entries = ctx
        .skills
        .read_skill_directory("skill://vfs-interop-skill", &SkillAccessScope::default())
        .expect("read dir");
    let dir_entry = entries
        .iter()
        .find(|e| e["name"].as_str() == Some("references"))
        .expect("references subdir");
    assert_eq!(dir_entry["mimeType"].as_str(), Some("inode/directory"));
    let file_entry = entries
        .iter()
        .find(|e| e["name"].as_str() == Some("SKILL.md"))
        .expect("SKILL.md file");
    assert!(file_entry["size"].as_i64().unwrap_or(0) > 0);
    assert!(file_entry["digest"]
        .as_str()
        .unwrap_or("")
        .starts_with("sha256:"));

    // Both /omni/mcp and /<service>/mcp emit shared { uri, resources, entries, resultType }
    let rpc_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "resources/directory/read",
        "params": { "uri": "skill://vfs-interop-skill" }
    })
    .to_string_compact()
    .into_bytes();
    for route in ["/omni/mcp", "/accounting/mcp"] {
        let (status, _, _, body) = ctx.handle_http("POST", route, &HashMap::new(), &rpc_body);
        assert_eq!(status, 200, "directory read failed on {}", route);
        let resp = JsonValue::parse(&String::from_utf8_lossy(&body)).unwrap();
        assert!(resp["result"]["resources"].is_array());
        assert!(resp["result"]["entries"].is_array());
        assert_eq!(
            resp["result"]["uri"].as_str(),
            Some("skill://vfs-interop-skill")
        );
        assert_eq!(resp["result"]["resultType"].as_str(), Some("complete"));
    }
}

#[test]
fn mcp_http_wire_reconciliation_auth_202_204_405_and_session_id() {
    let ctx = make_ctx(true);
    let group = ToolGroupRecord::new(
        "vfs-grp",
        "VFS Group",
        "Test group",
        vec![ToolGroupEntry {
            server_name: "accounting".to_string(),
            tool_name: None,
        }],
    );
    ctx.registry.save_tool_group(group);

    // 1. OMNI_REQUIRE_MCP_AUTH protects GET, POST, DELETE on all 3 endpoints
    for route in ["/omni/mcp", "/groups/vfs-grp/mcp", "/accounting/mcp"] {
        for method in ["GET", "POST", "DELETE"] {
            let (status, _, _, _) = ctx.handle_http(method, route, &HashMap::new(), b"{}");
            assert_eq!(
                status, 401,
                "Expected 401 for unauthenticated {} {}",
                method, route
            );
        }
    }

    let mut auth_headers = HashMap::new();
    auth_headers.insert(
        "authorization".to_string(),
        "Bearer agent_dev_token".to_string(),
    );

    // 2. initialize emits Mcp-Session-Id across all 3 endpoints
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "1.0" }
        }
    })
    .to_string_compact()
    .into_bytes();
    for route in ["/omni/mcp", "/groups/vfs-grp/mcp", "/accounting/mcp"] {
        let (status, _, hdrs, _) = ctx.handle_http("POST", route, &auth_headers, &init_body);
        assert_eq!(status, 200, "initialize failed on {}", route);
        assert!(
            hdrs.iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("mcp-session-id") && !v.is_empty()),
            "Missing Mcp-Session-Id on {}",
            route
        );
    }

    // 3. Notifications return HTTP 202 Accepted with empty body across all 3 endpoints
    let notif_body = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    })
    .to_string_compact()
    .into_bytes();
    for route in ["/omni/mcp", "/groups/vfs-grp/mcp", "/accounting/mcp"] {
        let (status, _, _, body) = ctx.handle_http("POST", route, &auth_headers, &notif_body);
        assert_eq!(status, 202, "Expected 202 on {}", route);
        assert!(body.is_empty(), "Expected empty body for 202 on {}", route);
    }

    // 4. DELETE /*/mcp returns 204 No Content
    for route in ["/omni/mcp", "/groups/vfs-grp/mcp", "/accounting/mcp"] {
        let (status, _, _, body) = ctx.handle_http("DELETE", route, &auth_headers, b"");
        assert_eq!(status, 204, "Expected 204 on DELETE {}", route);
        assert!(body.is_empty());
    }

    // 5. GET /omni/mcp and GET /groups/<slug>/mcp return 405 with Allow: POST, DELETE on SSE-only Accept
    let mut sse_headers = auth_headers.clone();
    sse_headers.insert("accept".to_string(), "text/event-stream".to_string());
    for route in ["/omni/mcp", "/groups/vfs-grp/mcp"] {
        let (status, _, hdrs, _) = ctx.handle_http("GET", route, &sse_headers, b"");
        assert_eq!(status, 405, "Expected 405 on SSE-only GET {}", route);
        assert!(hdrs
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("allow") && v == "POST, DELETE"));
    }

    // 6. Capabilities under 2026-07-28 advertise resources.listChanged = false
    let caps = build_server_capabilities(
        &ctx.config,
        CapabilityScope::Global,
        LATEST_MCP_PROTOCOL_VERSION,
    );
    assert_eq!(caps["resources"]["listChanged"].as_bool(), Some(false));

    // 7. GET /api/v1/vfs/tree?group=vfs-grp works for AuthRole::Agent
    let (tree_status, _, _, tree_body) =
        ctx.handle_http("GET", "/api/v1/vfs/tree?group=vfs-grp", &auth_headers, b"");
    assert_eq!(tree_status, 200);
    let tree_json = JsonValue::parse(&String::from_utf8_lossy(&tree_body)).unwrap();
    assert_eq!(tree_json["scope"].as_str(), Some("group:vfs-grp"));
    assert!(tree_json["commands"]["fuse3"]
        .as_str()
        .unwrap_or("")
        .contains("--group vfs-grp"));

    // 8. /metrics includes omni_vfs_* Prometheus metrics
    let (m_status, _, _, m_body) = ctx.handle_http("GET", "/metrics", &HashMap::new(), b"");
    assert_eq!(m_status, 200);
    let m_text = String::from_utf8_lossy(&m_body);
    assert!(m_text.contains("omni_vfs_mounts_active"));
}

#[test]
fn http_upstream_session_enforces_max_response_bytes_and_no_reinit_on_tool_call() {
    let url = "http://127.0.0.1:19991/mcp-vfs-test";
    let call_counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter_clone = call_counter.clone();

    register_mock_http(url, move |_path, body, _headers| {
        let req = JsonValue::parse(&String::from_utf8_lossy(body)).unwrap();
        let method = req["method"].as_str().unwrap_or("");
        if method == "initialize" {
            // Simulate a 2025-11-25-only upstream that rejects 2026-07-28 to test handshake fallback
            let pv = req["params"]["protocolVersion"].as_str().unwrap_or("");
            if pv == LATEST_MCP_PROTOCOL_VERSION {
                return (
                    200,
                    BTreeMap::new(),
                    json!({
                        "jsonrpc": "2.0",
                        "id": req["id"].clone(),
                        "error": { "code": -32602, "message": "Unsupported protocolVersion" }
                    })
                    .to_string_compact()
                    .into_bytes(),
                );
            }
            let mut h = BTreeMap::new();
            h.insert("mcp-session-id".to_string(), "sid-1".to_string());
            return (
                200,
                h,
                json!({
                    "jsonrpc": "2.0",
                    "id": req["id"].clone(),
                    "result": { "protocolVersion": "2025-11-25", "capabilities": {} }
                })
                .to_string_compact()
                .into_bytes(),
            );
        }
        if method == "tools/call" {
            counter_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // Return HTTP 404 to verify tools/call does NOT silently re-initialize & retry
            return (404, BTreeMap::new(), b"Session expired".to_vec());
        }
        if method == "resources/read" {
            // Return oversized payload > max_response_bytes
            return (200, BTreeMap::new(), vec![b'A'; 4096]);
        }
        (202, BTreeMap::new(), Vec::new())
    });

    let session = HttpUpstreamSession::new(
        "mock-vfs",
        url,
        None,
        BTreeMap::new(),
        SessionMode::Stateful,
        PathBuf::from("./secrets"),
        5_000,
        true,
    )
    .with_max_response_bytes(1024)
    .with_reinit_on_404(false);

    session.initialize().expect("initialize succeeds");
    // tools/call must NOT retry on 404
    let tool_err = session.call_tool("mutate_item", &json!({})).unwrap_err();
    assert!(tool_err.contains("404"));
    assert_eq!(call_counter.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Oversized response must be rejected by max_response_bytes
    let size_err = session.read_resource("doc://huge").unwrap_err();
    assert!(size_err.contains("max_response_bytes"));

    clear_mock_http(url);
}
