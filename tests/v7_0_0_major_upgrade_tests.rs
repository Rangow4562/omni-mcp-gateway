//! Comprehensive v7.0.0 Unified Major Upgrade Integration Test Suite.
//! Covers Workstreams 1–5 & OpenAPI 3.1.0 end-to-end.

use omni_mcp::config::{set_config, OmniConfig};
use omni_mcp::data_plane::ResponseProjectionEngine;
use omni_mcp::extension::file_uploads::{
    build_outbound_file_result, sanitize_content_disposition_filename,
    DefaultFileTransferWireAdapter, FileTransferWireAdapter,
};
use omni_mcp::extension::mcp_apps::{
    UI_URI_APPROVAL_CARD, UI_URI_CODEMODE_DST, UI_URI_TASK_DRAWER,
};
use omni_mcp::json::JsonValue;
use omni_mcp::models::{
    build_server_capabilities, CapabilityScope, ClientCapabilitiesMeta, RPCRequest,
    SamplingElicitationPolicy, EXT_MCP_APPS, LATEST_MCP_PROTOCOL_VERSION, MCP_APP_MIME_TYPE,
    METHOD_NOT_FOUND,
};
use omni_mcp::server::oauth_as::{
    mint_hs256_access_token, CLIENT_ASSERTION_TYPE_JWT_BEARER, GRANT_TYPE_JWT_BEARER,
};
use omni_mcp::server::ProductionGatewayContext;
use omni_mcp::storage::FileBlobStore;
use omni_mcp::telemetry::global_token_savings;
use omni_mcp::upstream::UpstreamCallbackHub;
use std::collections::HashMap;
use std::sync::Mutex;

static CONFIG_LOCK: Mutex<()> = Mutex::new(());

fn test_ctx_with_config(mut cfg: OmniConfig) -> ProductionGatewayContext {
    cfg.data_dir = std::env::temp_dir()
        .join(format!(
            "omni_v7_test_{}",
            omni_mcp::models::generate_ulid()
        ))
        .to_string_lossy()
        .into_owned();
    cfg.uploads_dir = std::path::PathBuf::from(&cfg.data_dir).join("uploads");
    cfg.secrets_dir = std::path::PathBuf::from(&cfg.data_dir).join("secrets");
    cfg.demo_seed = true;
    set_config(cfg.clone());
    ProductionGatewayContext::new(Some(cfg))
}

#[test]
fn test_ws1_rfc9728_path_scoped_discovery_and_absolute_www_authenticate() {
    let _g = CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = OmniConfig::from_env();
    cfg.public_base_url = "https://mcp.corp.example.com".to_string();
    cfg.oauth_authorization_servers = vec!["https://idp.corp.example.com".to_string()];
    cfg.auth_secret = "agent:agent_sec_v7,admin:admin_sec_v7".to_string();
    cfg.require_mcp_auth = true;
    let ctx = test_ctx_with_config(cfg);

    // 1. Root RFC 9728 protected resource metadata
    let (status, _, _, body) = ctx.handle_http(
        "GET",
        "/.well-known/oauth-protected-resource",
        &HashMap::new(),
        b"",
    );
    assert_eq!(status, 200);
    let root_doc = JsonValue::parse(&String::from_utf8_lossy(&body)).unwrap();
    assert_eq!(
        root_doc.get("resource").and_then(|v| v.as_str()),
        Some("https://mcp.corp.example.com")
    );
    assert_eq!(
        root_doc
            .get("authorization_servers")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_str()),
        Some("https://idp.corp.example.com")
    );

    // 2. Path-scoped RFC 9728 protected resource metadata
    let (status_scoped, _, _, body_scoped) = ctx.handle_http(
        "GET",
        "/.well-known/oauth-protected-resource/groups/billing/mcp",
        &HashMap::new(),
        b"",
    );
    assert_eq!(status_scoped, 200);
    let scoped_doc = JsonValue::parse(&String::from_utf8_lossy(&body_scoped)).unwrap();
    assert_eq!(
        scoped_doc.get("resource").and_then(|v| v.as_str()),
        Some("https://mcp.corp.example.com/groups/billing/mcp")
    );

    // 3. Unauthenticated POST /omni/mcp emits absolute WWW-Authenticate resource_metadata
    let (st_unauth, _, hdrs, _) = ctx.handle_http("POST", "/omni/mcp", &HashMap::new(), b"{}");
    assert_eq!(st_unauth, 401);
    let www = hdrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("www-authenticate"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert_eq!(
        www,
        "Bearer resource_metadata=\"https://mcp.corp.example.com/.well-known/oauth-protected-resource/omni/mcp\""
    );
}

#[test]
fn test_ws1_2026_07_28_capability_hygiene_and_sampling_deprecation() {
    let _g = CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = OmniConfig::from_env();
    cfg.strict_2026_deprecations = false;
    set_config(cfg.clone());

    // 2026-07-28 omits "logging"; 2025-11-25 preserves "logging"
    let caps_2026 =
        build_server_capabilities(&cfg, CapabilityScope::Global, LATEST_MCP_PROTOCOL_VERSION);
    assert!(
        caps_2026.get("logging").is_none(),
        "2026-07-28 must omit legacy logging capability"
    );
    assert!(caps_2026
        .get("extensions")
        .and_then(|e| e.get(EXT_MCP_APPS))
        .is_some());

    let caps_2025 = build_server_capabilities(&cfg, CapabilityScope::Global, "2025-11-25");
    assert!(
        caps_2025.get("logging").is_some(),
        "2025-11-25 must retain logging capability"
    );

    // UpstreamCallbackHub strict deprecation toggle
    let hub = UpstreamCallbackHub::new();
    cfg.strict_2026_deprecations = true;
    set_config(cfg.clone());
    let strict_reply = hub.handle_reverse_request(
        "upstream-a",
        JsonValue::from(1i64),
        "sampling/createMessage",
        omni_mcp::json!({"maxTokens": 100}),
        SamplingElicitationPolicy::RelayToClient,
        500,
        Some(LATEST_MCP_PROTOCOL_VERSION),
    );
    assert_eq!(
        strict_reply
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64()),
        Some(METHOD_NOT_FOUND as i64)
    );

    // Inbound sampling/createMessage strict rejection under 2026-07-28
    let ctx = test_ctx_with_config(cfg.clone());
    let req = RPCRequest {
        jsonrpc: "2.0".to_string(),
        id: JsonValue::from(7i64),
        method: "sampling/createMessage".to_string(),
        params: omni_mcp::json!({
            "_meta": { "protocolVersion": LATEST_MCP_PROTOCOL_VERSION }
        }),
    };
    let resp = ctx.omni_mcp.handle_request(&req, "agent", None);
    assert_eq!(
        resp.error.as_ref().map(|e| e.code),
        Some(METHOD_NOT_FOUND),
        "Strict mode must reject inbound sampling/createMessage with METHOD_NOT_FOUND"
    );

    cfg.strict_2026_deprecations = false;
    set_config(cfg);
}

#[test]
fn test_ws2_ema_id_jag_rfc7523_and_rfc9207_and_prod_guard() {
    let _g = CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = OmniConfig::from_env();
    cfg.env = "production".to_string();
    cfg.public_base_url = "https://mcp.corp.example.com".to_string();
    cfg.jwt_secret = Some("super_secret_hs256_key_v7".to_string());
    cfg.ema_trusted_issuers = vec!["https://identity.anthropic.com/issuers/org_123".to_string()];
    let ctx = test_ctx_with_config(cfg);

    // 1. RFC 8414 metadata
    let (st, _, _, body) = ctx.handle_http(
        "GET",
        "/.well-known/oauth-authorization-server",
        &HashMap::new(),
        b"",
    );
    assert_eq!(st, 200);
    let meta = JsonValue::parse(&String::from_utf8_lossy(&body)).unwrap();
    let grants = meta
        .get("grant_types_supported")
        .and_then(|v| v.as_array())
        .unwrap();
    assert!(grants
        .iter()
        .any(|g| g.as_str() == Some(GRANT_TYPE_JWT_BEARER)));

    // 2. EMA/ID-JAG exchange with client_secret_post
    let assertion = mint_hs256_access_token(
        b"super_secret_hs256_key_v7",
        "https://identity.anthropic.com/issuers/org_123",
        "alice@corp.example.com",
        "operator",
        "operator",
        Some("https://mcp.corp.example.com"),
        300,
    );
    let form = format!(
        "grant_type={}&client_id=claude-enterprise&client_secret=super_secret_hs256_key_v7&assertion={}&resource=https://mcp.corp.example.com",
        GRANT_TYPE_JWT_BEARER, assertion
    );
    let (st_tok, _, _, tok_body) =
        ctx.handle_http("POST", "/oauth/token", &HashMap::new(), form.as_bytes());
    assert_eq!(st_tok, 200, "EMA jwt-bearer exchange must succeed");
    let tok_json = JsonValue::parse(&String::from_utf8_lossy(&tok_body)).unwrap();
    assert!(tok_json
        .get("access_token")
        .and_then(|v| v.as_str())
        .is_some());
    assert!(
        tok_json.get("refresh_token").is_none(),
        "EMA ID-JAG must NOT issue refresh_token"
    );

    // 3. EMA/ID-JAG exchange with private_key_jwt
    let client_assertion = mint_hs256_access_token(
        b"super_secret_hs256_key_v7",
        "claude-enterprise",
        "claude-enterprise",
        "agent",
        "agent",
        Some("https://mcp.corp.example.com/oauth/token"),
        300,
    );
    let form_pkj = format!(
        "grant_type={}&client_assertion_type={}&client_assertion={}&assertion={}",
        GRANT_TYPE_JWT_BEARER, CLIENT_ASSERTION_TYPE_JWT_BEARER, client_assertion, assertion
    );
    let (st_pkj, _, _, _) =
        ctx.handle_http("POST", "/oauth/token", &HashMap::new(), form_pkj.as_bytes());
    assert_eq!(st_pkj, 200, "private_key_jwt client auth must succeed");

    // 4. Untrusted issuer rejected
    let bad_assertion = mint_hs256_access_token(
        b"super_secret_hs256_key_v7",
        "https://evil.example.com",
        "mallory",
        "admin",
        "admin",
        None,
        300,
    );
    let bad_form = format!(
        "grant_type={}&client_id=c&client_secret=super_secret_hs256_key_v7&assertion={}",
        GRANT_TYPE_JWT_BEARER, bad_assertion
    );
    let (st_bad, _, _, _) =
        ctx.handle_http("POST", "/oauth/token", &HashMap::new(), bad_form.as_bytes());
    assert_eq!(st_bad, 401);

    // 5. Production ?access_token= guard on /api/v1/oauth/callback
    let (st_direct, _, _, _) = ctx.handle_http(
        "GET",
        "/api/v1/oauth/callback?state=st_123&access_token=leaked_tok",
        &HashMap::new(),
        b"",
    );
    assert_eq!(st_direct, 400);

    // 6. RFC 9207 issuer mismatch rejected
    let mut admin_hdrs = HashMap::new();
    admin_hdrs.insert(
        "authorization".to_string(),
        "Bearer admin_dev_token".to_string(),
    );
    let (st_auth, _, _, auth_body) = ctx.handle_http(
        "GET",
        "/api/v1/oauth/authorize/linear?issuer=https://idp.linear.app",
        &admin_hdrs,
        b"",
    );
    assert_eq!(st_auth, 200);
    let state = JsonValue::parse(&String::from_utf8_lossy(&auth_body))
        .unwrap()
        .get("state")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let (st_iss_mismatch, _, _, _) = ctx.handle_http(
        "GET",
        &format!(
            "/api/v1/oauth/callback?state={}&code=abc&iss=https://attacker.example.com",
            state
        ),
        &HashMap::new(),
        b"",
    );
    assert_eq!(st_iss_mismatch, 400);
}

#[cfg(feature = "builtin-oauth-as")]
#[test]
fn test_ws2_builtin_oauth_as_pkce_dcr_and_refresh_rotation() {
    use ring::digest::{digest, SHA256};

    let _g = CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = OmniConfig::from_env();
    cfg.public_base_url = "https://mcp.selfhosted.example.com".to_string();
    cfg.jwt_secret = Some("builtin_as_secret_v7".to_string());
    cfg.oauth_as_allow_dcr = true;
    let ctx = test_ctx_with_config(cfg);

    // 1. DCR registration
    let dcr_body = omni_mcp::json!({
        "redirect_uris": ["http://127.0.0.1:9999/cb"]
    })
    .to_string_compact();
    let (st_dcr, _, _, dcr_resp) = ctx.handle_http(
        "POST",
        "/oauth/register",
        &HashMap::new(),
        dcr_body.as_bytes(),
    );
    assert_eq!(st_dcr, 201);
    let dcr_json = JsonValue::parse(&String::from_utf8_lossy(&dcr_resp)).unwrap();
    let client_id = dcr_json.get("client_id").and_then(|v| v.as_str()).unwrap();

    // 2. PKCE S256 authorize -> 302 redirect with code + RFC 9207 iss
    let verifier = "omni_pkce_verifier_string_with_sufficient_entropy_123456";
    let h = digest(&SHA256, verifier.as_bytes());
    let challenge = {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let input = h.as_ref();
        let mut out = String::new();
        let mut i = 0;
        while i + 3 <= input.len() {
            let n =
                ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
            out.push(TABLE[(n & 63) as usize] as char);
            i += 3;
        }
        let rem = input.len() - i;
        if rem == 2 {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        }
        out
    };
    let auth_path = format!(
        "/oauth/authorize?response_type=code&client_id={}&redirect_uri=http://127.0.0.1:9999/cb&code_challenge={}&code_challenge_method=S256&state=xyz",
        client_id, challenge
    );
    let (st_auth, _, hdrs, _) = ctx.handle_http("GET", &auth_path, &HashMap::new(), b"");
    assert_eq!(st_auth, 302);
    let loc = hdrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .map(|(_, v)| v.clone())
        .unwrap();
    assert!(
        loc.contains("iss="),
        "RFC 9207 iss must be present in redirect"
    );
    let code = loc
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();

    // 3. Exchange authorization_code with PKCE verifier -> access_token + refresh_token
    let ex_body = format!(
        "grant_type=authorization_code&code={}&code_verifier={}&client_id={}&redirect_uri=http://127.0.0.1:9999/cb",
        code, verifier, client_id
    );
    let (st_ex, _, _, ex_resp) =
        ctx.handle_http("POST", "/oauth/token", &HashMap::new(), ex_body.as_bytes());
    assert_eq!(st_ex, 200);
    let ex_json = JsonValue::parse(&String::from_utf8_lossy(&ex_resp)).unwrap();
    let rt1 = ex_json
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();

    // 4. Refresh token rotation succeeds once, then replay of rt1 fails!
    let rot_body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={}",
        rt1, client_id
    );
    let (st_rot1, _, _, rot1_resp) =
        ctx.handle_http("POST", "/oauth/token", &HashMap::new(), rot_body.as_bytes());
    assert_eq!(st_rot1, 200);
    let rt2 = JsonValue::parse(&String::from_utf8_lossy(&rot1_resp))
        .unwrap()
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    assert_ne!(rt1, rt2);

    let (st_replay, _, _, _) =
        ctx.handle_http("POST", "/oauth/token", &HashMap::new(), rot_body.as_bytes());
    assert_eq!(st_replay, 400, "Replaying rotated refresh_token must fail");

    // 5. Security regression: unregistered non-CIMD client cannot open-redirect to external URL
    let evil_auth = format!(
        "/oauth/authorize?response_type=code&client_id=unregistered_client&redirect_uri=https://evil.example/steal&code_challenge={}&code_challenge_method=S256",
        challenge
    );
    let (st_evil, _, _, _) = ctx.handle_http("GET", &evil_auth, &HashMap::new(), b"");
    assert_eq!(
        st_evil, 400,
        "Unregistered client must be rejected for non-loopback redirect_uri"
    );

    // 6. Security regression: authorization_code exchange without redirect_uri must fail
    let (st_auth2, _, hdrs2, _) = ctx.handle_http("GET", &auth_path, &HashMap::new(), b"");
    assert_eq!(st_auth2, 302);
    let loc2 = hdrs2
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .map(|(_, v)| v.clone())
        .unwrap();
    let code2 = loc2
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();
    let missing_redir = format!(
        "grant_type=authorization_code&code={}&code_verifier={}&client_id={}",
        code2, verifier, client_id
    );
    let (st_no_redir, _, _, _) = ctx.handle_http(
        "POST",
        "/oauth/token",
        &HashMap::new(),
        missing_redir.as_bytes(),
    );
    assert_eq!(
        st_no_redir, 400,
        "Omitting redirect_uri on authorization_code exchange must fail"
    );
}

#[test]
fn test_ws3_file_download_expiring_tokens_origin_and_headers() {
    let _g = CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = OmniConfig::from_env();
    cfg.enable_file_uploads_extension = true;
    cfg.file_download_allowed_origins = vec!["https://studio.corp.example.com".to_string()];
    let ctx = test_ctx_with_config(cfg);

    let rec = ctx
        .file_store
        .put_file(
            None,
            "../evil/report 2026.csv",
            "text/csv",
            "agent",
            b"col1,col2\n1,2\n",
        )
        .unwrap();

    // Expired token rejected immediately
    let expired_tok = FileBlobStore::sign_token_with_expiry("download", &rec.file_id, 1);
    assert!(!FileBlobStore::verify_token(
        "download",
        &rec.file_id,
        &expired_tok
    ));
    let (st_exp, _, _, _) = ctx.handle_http(
        "GET",
        &format!(
            "/api/v1/files/download/{}?token={}",
            rec.file_id, expired_tok
        ),
        &HashMap::new(),
        b"",
    );
    assert_eq!(st_exp, 401);

    // Valid token + disallowed origin rejected with 403
    let valid_tok = FileBlobStore::sign_token("download", &rec.file_id);
    let mut bad_hdrs = HashMap::new();
    bad_hdrs.insert("origin".to_string(), "https://evil.example.com".to_string());
    let (st_orig, _, _, _) = ctx.handle_http(
        "GET",
        &format!("/api/v1/files/download/{}?token={}", rec.file_id, valid_tok),
        &bad_hdrs,
        b"",
    );
    assert_eq!(st_orig, 403);

    // Valid token + allowed origin returns 200 with sanitized Content-Disposition + nosniff
    let mut ok_hdrs = HashMap::new();
    ok_hdrs.insert(
        "origin".to_string(),
        "https://studio.corp.example.com".to_string(),
    );
    let (st_ok, _, resp_hdrs, bytes) = ctx.handle_http(
        "GET",
        &format!("/api/v1/files/download/{}?token={}", rec.file_id, valid_tok),
        &ok_hdrs,
        b"",
    );
    assert_eq!(st_ok, 200);
    assert_eq!(bytes, b"col1,col2\n1,2\n");
    let cd = resp_hdrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-disposition"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert_eq!(cd, "attachment; filename=\"report 2026.csv\"");
    assert_eq!(
        sanitize_content_disposition_filename("../../bad\"name.txt"),
        "badname.txt"
    );

    // Modular FileTransferWireAdapter
    let adapter = DefaultFileTransferWireAdapter;
    let out = adapter.format_outbound_file_result("https://mcp.example.com", &rec, &valid_tok);
    assert!(out
        .get("_meta")
        .and_then(|m| m.get("io.modelcontextprotocol/files"))
        .is_some());
    assert_eq!(
        build_outbound_file_result("https://mcp.example.com", &rec, &valid_tok)
            .get("content")
            .and_then(|c| c.as_array())
            .and_then(|a| a.first())
            .and_then(|i| i.get("type"))
            .and_then(|t| t.as_str()),
        Some("resource_link")
    );
}

#[test]
fn test_ws4_mcp_apps_resources_and_ui_meta() {
    let _g = CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = OmniConfig::from_env();
    cfg.enable_apps_extension = true;
    let ctx = test_ctx_with_config(cfg);

    // 1. resources/list includes all 3 ui://omni/* MCP Apps
    let list_req = RPCRequest {
        jsonrpc: "2.0".to_string(),
        id: JsonValue::from(1i64),
        method: "resources/list".to_string(),
        params: JsonValue::object(),
    };
    let list_resp = ctx.omni_mcp.handle_request(&list_req, "agent", None);
    let resources = list_resp
        .result
        .as_ref()
        .and_then(|r| r.get("resources"))
        .and_then(|a| a.as_array())
        .unwrap();
    for uri in [
        UI_URI_APPROVAL_CARD,
        UI_URI_TASK_DRAWER,
        UI_URI_CODEMODE_DST,
    ] {
        assert!(
            resources
                .iter()
                .any(|r| r.get("uri").and_then(|u| u.as_str()) == Some(uri)),
            "Expected MCP App '{}' in resources/list",
            uri
        );
    }

    // 2. resources/read returns text/html;profile=mcp-app
    let read_req = RPCRequest {
        jsonrpc: "2.0".to_string(),
        id: JsonValue::from(2i64),
        method: "resources/read".to_string(),
        params: omni_mcp::json!({ "uri": UI_URI_APPROVAL_CARD }),
    };
    let read_resp = ctx.omni_mcp.handle_request(&read_req, "agent", None);
    let item = read_resp
        .result
        .as_ref()
        .and_then(|r| r.get("contents"))
        .and_then(|a| a.as_array())
        .and_then(|a| a.first())
        .unwrap();
    assert_eq!(
        item.get("mimeType").and_then(|v| v.as_str()),
        Some(MCP_APP_MIME_TYPE)
    );
    assert!(item
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .contains("postMessage"));

    // 3. simulate_codemode attaches _meta.ui.resourceUri when client declares apps capability
    let sim_req = RPCRequest {
        jsonrpc: "2.0".to_string(),
        id: JsonValue::from(3i64),
        method: "tools/call".to_string(),
        params: omni_mcp::json!({
            "name": "simulate_codemode",
            "arguments": { "code": "async () => { return { ok: true }; }", "runs": 1, "seed": 7 },
            "_meta": { "clientCapabilities": { "extensions": { "io.modelcontextprotocol/apps": {} } } }
        }),
    };
    let caps = ClientCapabilitiesMeta::from_params(&sim_req.params);
    assert!(caps.apps);
    let sim_resp = ctx.omni_mcp.handle_request(&sim_req, "agent", None);
    assert_eq!(
        sim_resp
            .result
            .as_ref()
            .and_then(|r| r.get("_meta"))
            .and_then(|m| m.get("ui"))
            .and_then(|u| u.get("resourceUri"))
            .and_then(|v| v.as_str()),
        Some(UI_URI_CODEMODE_DST)
    );
}

#[test]
fn test_ws5_token_savings_roi_telemetry_and_openapi_310() {
    let _g = CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = OmniConfig::from_env();
    let ctx = test_ctx_with_config(cfg);

    // Exercise _projection hook
    let big = omni_mcp::json!({
        "id": "drv_1",
        "status": "active",
        "huge_blob": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    });
    let proj = ResponseProjectionEngine::apply_projection(&big, Some(&["id".to_string()]));
    assert!(proj.get("huge_blob").is_none());

    // Record explicit skill/task sample
    global_token_savings().record(
        "codemode",
        Some("billing"),
        Some("omni-codemode"),
        Some("task_1"),
        4000,
        400,
    );

    // 1. GET /api/v1/telemetry/token-savings enforces AuthRole::Operator
    let (st_unauth, _, _, _) = ctx.handle_http(
        "GET",
        "/api/v1/telemetry/token-savings",
        &HashMap::new(),
        b"",
    );
    assert_eq!(st_unauth, 401);

    let mut op_hdrs = HashMap::new();
    op_hdrs.insert(
        "authorization".to_string(),
        "Bearer operator_dev_token".to_string(),
    );
    let (st, _, _, body) = ctx.handle_http("GET", "/api/v1/telemetry/token-savings", &op_hdrs, b"");
    assert_eq!(st, 200);
    let roi = JsonValue::parse(&String::from_utf8_lossy(&body)).unwrap();
    assert!(
        roi.get("saved_tokens")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            > 0
    );
    assert!(roi
        .get("by_surface")
        .and_then(|m| m.get("projection"))
        .is_some());
    assert!(roi
        .get("by_skill")
        .and_then(|m| m.get("omni-codemode"))
        .is_some());

    // 2. Prometheus /metrics includes omni_tokens_saved_total
    let (st_m, _, _, m_body) = ctx.handle_http("GET", "/metrics", &HashMap::new(), b"");
    assert_eq!(st_m, 200);
    let m_text = String::from_utf8_lossy(&m_body);
    assert!(m_text.contains("omni_tokens_saved_total"));

    // 3. OpenAPI 3.1.0 schema
    let (st_oa, _, _, oa_body) = ctx.handle_http("GET", "/openapi.json", &HashMap::new(), b"");
    assert_eq!(st_oa, 200);
    let oa = JsonValue::parse(&String::from_utf8_lossy(&oa_body)).unwrap();
    assert_eq!(oa.get("openapi").and_then(|v| v.as_str()), Some("3.1.0"));
    assert!(oa
        .get("paths")
        .and_then(|p| p.get("/api/v1/telemetry/token-savings"))
        .is_some());
    assert!(oa
        .get("paths")
        .and_then(|p| p.get("/oauth/token"))
        .is_some());
}

#[cfg(feature = "sandbox-wasm")]
#[test]
fn test_ws3_wasm_abi_v2_file_write_chunk_commit_and_quotas() {
    use omni_mcp::data_plane::codemode::{WasmFileCommitter, WasmSandboxExecutor};
    use omni_mcp::models::{FeatureStatus, EXT_MCP_FILES};
    use std::sync::Arc;

    fn push_uleb(buf: &mut Vec<u8>, mut val: u32) {
        loop {
            let mut b = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                b |= 0x80;
            }
            buf.push(b);
            if val == 0 {
                break;
            }
        }
    }
    fn push_sleb(buf: &mut Vec<u8>, mut val: i64) {
        loop {
            let b = (val & 0x7f) as u8;
            val >>= 7;
            let done = (val == 0 && (b & 0x40) == 0) || (val == -1 && (b & 0x40) != 0);
            buf.push(if done { b } else { b | 0x80 });
            if done {
                break;
            }
        }
    }
    fn push_str(buf: &mut Vec<u8>, s: &str) {
        push_uleb(buf, s.len() as u32);
        buf.extend_from_slice(s.as_bytes());
    }
    fn push_section(wasm: &mut Vec<u8>, id: u8, payload: &[u8]) {
        wasm.push(id);
        push_uleb(wasm, payload.len() as u32);
        wasm.extend_from_slice(payload);
    }

    // Build a valid Wasm ABI v2 module:
    // - imports:
    //     func 0: omni::file_write_chunk(i32, i32, i32) -> i32
    //     func 1: omni::file_commit(i32, i32, i32, i32, i32, i32, i32) -> i32
    // - exports: memory (2 pages), omni_alloc(i32)->i32 (func 2), omni_run(i32,i32)->i64 (func 3)
    // - data segment at offset 0:
    //     [0..6]   "hello "
    //     [6..22]  "v7-wasm-artifact"
    //     [32..42] "report.txt"
    //     [48..58] "text/plain"
    //     [64..73] "{\"ok\":1} " (8 bytes: "{\"ok\":1}")
    // - omni_run:
    //     1. calls file_write_chunk(1, 0, 262145) -> MUST return -1 (256 KiB cap), else trap
    //     2. calls file_write_chunk(1, 0, 6) -> MUST return 6
    //     3. calls file_write_chunk(1, 6, 16) -> MUST return 16
    //     4. calls file_commit(1, 32, 10, 48, 10, 1024, 128) -> MUST return > 0
    //     5. returns ((64 << 32) | 8) ("{\"ok\":1}")
    let mut wasm = Vec::from(&b"\0asm\x01\0\0\0"[..]);

    // Type section (1): 4 types
    let mut types = Vec::new();
    push_uleb(&mut types, 4);
    // type 0: (i32, i32, i32) -> (i32)
    types.extend_from_slice(&[0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
    // type 1: (i32, i32, i32, i32, i32, i32, i32) -> (i32)
    types.extend_from_slice(&[0x60, 7, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
    // type 2: (i32) -> (i32)
    types.extend_from_slice(&[0x60, 1, 0x7f, 1, 0x7f]);
    // type 3: (i32, i32) -> (i64)
    types.extend_from_slice(&[0x60, 2, 0x7f, 0x7f, 1, 0x7e]);
    push_section(&mut wasm, 1, &types);

    // Import section (2)
    let mut imports = Vec::new();
    push_uleb(&mut imports, 2);
    push_str(&mut imports, "omni");
    push_str(&mut imports, "file_write_chunk");
    imports.extend_from_slice(&[0x00, 0]);
    push_str(&mut imports, "omni");
    push_str(&mut imports, "file_commit");
    imports.extend_from_slice(&[0x00, 1]);
    push_section(&mut wasm, 2, &imports);

    // Function section (3): func 2 -> type 2, func 3 -> type 3
    let mut funcs = Vec::new();
    push_uleb(&mut funcs, 2);
    funcs.push(2);
    funcs.push(3);
    push_section(&mut wasm, 3, &funcs);

    // Memory section (5): min 2 pages
    let mut mem = Vec::new();
    push_uleb(&mut mem, 1);
    mem.extend_from_slice(&[0x00, 2]);
    push_section(&mut wasm, 5, &mem);

    // Export section (7)
    let mut exports = Vec::new();
    push_uleb(&mut exports, 3);
    push_str(&mut exports, "memory");
    exports.extend_from_slice(&[0x02, 0]);
    push_str(&mut exports, "omni_alloc");
    exports.extend_from_slice(&[0x00, 2]);
    push_str(&mut exports, "omni_run");
    exports.extend_from_slice(&[0x00, 3]);
    push_section(&mut wasm, 7, &exports);

    // Code section (10)
    // func 2 (omni_alloc): returns 4096
    let mut alloc_body = vec![0x00]; // 0 locals
    alloc_body.push(0x41);
    push_sleb(&mut alloc_body, 4096);
    alloc_body.push(0x0b);

    // func 3 (omni_run)
    let mut run_body = vec![0x00]; // 0 locals
                                   // 1. file_write_chunk(1, 0, 262145) != -1 => unreachable
    run_body.push(0x41);
    push_sleb(&mut run_body, 1);
    run_body.push(0x41);
    push_sleb(&mut run_body, 0);
    run_body.push(0x41);
    push_sleb(&mut run_body, 262_145);
    run_body.extend_from_slice(&[0x10, 0]); // call file_write_chunk
    run_body.push(0x41);
    push_sleb(&mut run_body, -1);
    run_body.push(0x47); // i32.ne
    run_body.extend_from_slice(&[0x04, 0x40, 0x00, 0x0b]); // if unreachable end

    // 2. file_write_chunk(1, 0, 6) != 6 => unreachable
    run_body.extend_from_slice(&[0x41, 1, 0x41, 0, 0x41, 6, 0x10, 0]);
    run_body.extend_from_slice(&[0x41, 6, 0x47, 0x04, 0x40, 0x00, 0x0b]);

    // 3. file_write_chunk(1, 6, 16) != 16 => unreachable
    run_body.extend_from_slice(&[0x41, 1, 0x41, 6, 0x41, 16, 0x10, 0]);
    run_body.extend_from_slice(&[0x41, 16, 0x47, 0x04, 0x40, 0x00, 0x0b]);

    // 4. file_commit(1, 32, 10, 48, 10, 1024, 128) <= 0 => unreachable
    run_body.push(0x41);
    push_sleb(&mut run_body, 1);
    run_body.push(0x41);
    push_sleb(&mut run_body, 32);
    run_body.push(0x41);
    push_sleb(&mut run_body, 10);
    run_body.push(0x41);
    push_sleb(&mut run_body, 48);
    run_body.push(0x41);
    push_sleb(&mut run_body, 10);
    run_body.push(0x41);
    push_sleb(&mut run_body, 1024);
    run_body.push(0x41);
    push_sleb(&mut run_body, 128);
    run_body.extend_from_slice(&[0x10, 1]); // call file_commit
    run_body.extend_from_slice(&[0x41, 0, 0x4c, 0x04, 0x40, 0x00, 0x0b]); // i32.le_s => unreachable

    // 5. Return (64i64 << 32) | 8
    run_body.push(0x42);
    push_sleb(&mut run_body, (64i64 << 32) | 8);
    run_body.push(0x0b);

    let mut code = Vec::new();
    push_uleb(&mut code, 2);
    push_uleb(&mut code, alloc_body.len() as u32);
    code.extend_from_slice(&alloc_body);
    push_uleb(&mut code, run_body.len() as u32);
    code.extend_from_slice(&run_body);
    push_section(&mut wasm, 10, &code);

    // Data section (11): 1 segment at offset 0
    let mut mem_init = vec![0u8; 80];
    mem_init[0..6].copy_from_slice(b"hello ");
    mem_init[6..22].copy_from_slice(b"v7-wasm-artifact");
    mem_init[32..42].copy_from_slice(b"report.txt");
    mem_init[48..58].copy_from_slice(b"text/plain");
    mem_init[64..72].copy_from_slice(b"{\"ok\":1}");

    let mut data = Vec::new();
    push_uleb(&mut data, 1);
    data.extend_from_slice(&[0x00, 0x41, 0x00, 0x0b]); // active segment, offset 0
    push_uleb(&mut data, mem_init.len() as u32);
    data.extend_from_slice(&mem_init);
    push_section(&mut wasm, 11, &data);

    let _g = CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = OmniConfig::from_env();
    cfg.enable_file_uploads_extension = true;
    cfg.public_base_url = "https://mcp.corp.example.com".to_string();
    let ctx = test_ctx_with_config(cfg);

    let fs_commit = ctx.file_store.clone();
    let committer: WasmFileCommitter =
        Arc::new(move |filename: &str, mime_type: &str, bytes: &[u8]| {
            fs_commit.put_file(None, filename, mime_type, "wasm-agent", bytes)
        });

    let executor = WasmSandboxExecutor::default();
    let out = executor.execute_wasm_abi_v2_with_artifacts(
        &wasm,
        &omni_mcp::json!({}),
        None,
        Vec::new(),
        Some(committer.clone()),
        None,
    );
    assert_eq!(out.feature_status, FeatureStatus::Ok, "err={:?}", out.error);
    let file_meta = out
        .result
        .get("_meta")
        .and_then(|m| m.get(EXT_MCP_FILES))
        .expect("_meta['io.modelcontextprotocol/files'] must be attached");
    let file_id = file_meta
        .get("fileId")
        .and_then(|v| v.as_str())
        .expect("fileId must be present");
    let content0 = out
        .result
        .get("content")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .expect("resource_link content entry must be present");
    assert_eq!(
        content0.get("type").and_then(|v| v.as_str()),
        Some("resource_link")
    );
    let committed_bytes = ctx.file_store.read_range(file_id, 0, 1024).unwrap();
    assert_eq!(committed_bytes, b"hello v7-wasm-artifact");

    // Low fuel budget must trigger fuel exhaustion
    let low_fuel_exec = WasmSandboxExecutor {
        max_fuel: 25,
        ..WasmSandboxExecutor::default()
    };
    let fuel_out = low_fuel_exec.execute_wasm_abi_v2_with_artifacts(
        &wasm,
        &omni_mcp::json!({}),
        None,
        Vec::new(),
        Some(committer),
        None,
    );
    assert_eq!(fuel_out.feature_status, FeatureStatus::FuelExhausted);
}

#[test]
fn test_ws3_live_tcp_chunked_streaming_download_over_512kib() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::time::Duration;

    let _g = CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = OmniConfig::from_env();
    cfg.enable_file_uploads_extension = true;
    cfg.file_download_allowed_origins = vec!["https://studio.corp.example.com".to_string()];
    let ctx = Arc::new(test_ctx_with_config(cfg));

    // Store 600 KiB payload (3 x 256 KiB chunks)
    let payload_len = 600 * 1024usize;
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect();
    let rec = ctx
        .file_store
        .put_file(
            None,
            "large_export.bin",
            "application/octet-stream",
            "agent",
            &payload,
        )
        .unwrap();
    let tok = FileBlobStore::sign_token("download", &rec.file_id);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let ctx_srv = ctx.clone();
    let srv_thread = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        omni_mcp::server::listener::handle_connection(stream, &ctx_srv);
    });

    let mut client = TcpStream::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!(
        "GET /api/v1/files/download/{}?token={} HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://studio.corp.example.com\r\nConnection: close\r\n\r\n",
        rec.file_id, tok
    );
    client.write_all(req.as_bytes()).unwrap();
    let mut raw_resp = Vec::new();
    client.read_to_end(&mut raw_resp).unwrap();
    let _ = srv_thread.join();

    let hdr_end = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header delimiter");
    let hdr_str = String::from_utf8_lossy(&raw_resp[..hdr_end]);
    let body = &raw_resp[hdr_end + 4..];

    assert!(hdr_str.starts_with("HTTP/1.1 200 OK"), "hdr={}", hdr_str);
    assert!(hdr_str.contains("Content-Disposition: attachment; filename=\"large_export.bin\""));
    assert!(hdr_str.contains("X-Content-Type-Options: nosniff"));
    assert!(hdr_str.contains("Access-Control-Allow-Origin: https://studio.corp.example.com"));
    assert_eq!(body.len(), payload.len());
    assert_eq!(body, payload.as_slice());
}
