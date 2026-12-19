//! Phase 1 Upgrade Tests (P0-3, P0-2, P1-8):
//! - P0-3: Zero-FS-side-effect remote CLI & hardened `validate_upstream_url_and_resolve`
//! - P0-2: Cryptographically verified VFS mutation approvals (`VfsApprovalSigner`,
//!   `POST /api/v1/vfs/approve`, replay protection, audit trail, `omni fs approve`)
//! - P1-8: Binary skill attachments in SEP-2640 (`SkillFileEntry::new_binary`, `blob` over MCP,
//!   decoded raw bytes over VFS)

use omni_mcp::config::{try_get_config, OmniConfig};
use omni_mcp::control_plane::SkillAccessScope;
use omni_mcp::extension::vfs_approval::{
    canonical_args_sha256, VfsApprovalReplayCache, VfsApprovalSigner,
};
use omni_mcp::json;
use omni_mcp::json::JsonValue;
use omni_mcp::models::{
    decode_base64_standard, encode_base64_standard, SessionMode, SkillFileEntry, SkillRecord,
};
use omni_mcp::server::ProductionGatewayContext;
use omni_mcp::storage::audit_log::sha256_hex;
use omni_mcp::upstream::http::{
    clear_mock_http, extract_sni_host, register_mock_http, validate_resolved_addrs,
    validate_upstream_url_and_resolve, HttpUpstreamSession,
};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

fn unique_test_data_dir() -> String {
    static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("omni_v75_test_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::create_dir_all(&dir);
    dir.to_string_lossy().into_owned()
}

fn make_ctx(auth_secret: &str) -> ProductionGatewayContext {
    let mut cfg = OmniConfig::from_env();
    cfg.data_dir = unique_test_data_dir();
    cfg.demo_seed = true;
    cfg.require_mcp_auth = false;
    cfg.auth_secret = auth_secret.to_string();
    ProductionGatewayContext::new(Some(cfg))
}

// ============================================================================
// P0-3: Zero-FS-Side-Effect Remote CLI & Hardened URL/SSRF Validation
// ============================================================================

#[test]
fn p0_3_validate_upstream_url_hardening_and_ipv6_ssrf() {
    // 1. Reject CR/LF/whitespace/control characters
    for bad in [
        "http://127.0.0.1:8080/mcp\r\nX-Injected: 1",
        "http://127.0.0.1:8080/mcp\n",
        "http://127.0.0.1:8080/m cp",
        " http://127.0.0.1:8080/mcp",
        "http://127.0.0.1:8080/\tfoo",
    ] {
        assert!(
            validate_upstream_url_and_resolve(bad, true).is_err(),
            "expected whitespace/control rejection for {:?}",
            bad
        );
    }

    // 2. Reject '@' userinfo SSRF bypass
    for bad in [
        "http://user:pass@127.0.0.1:8080/mcp",
        "http://allowed.example.com@169.254.169.254/latest",
        "http://@127.0.0.1:8080/",
    ] {
        let err = validate_upstream_url_and_resolve(bad, true).unwrap_err();
        assert!(
            err.contains("userinfo") || err.contains('@'),
            "expected userinfo rejection for {:?}, got: {}",
            bad,
            err
        );
    }

    // 3. Authority splits cleanly before '/', '?', and '#' (and fragments are stripped)
    let (addr, auth, path) =
        validate_upstream_url_and_resolve("http://127.0.0.1:8080?foo=bar#frag", true).unwrap();
    assert_eq!(addr.port(), 8080);
    assert_eq!(auth, "127.0.0.1:8080");
    assert_eq!(path, "/?foo=bar");

    let (_, auth2, path2) =
        validate_upstream_url_and_resolve("http://127.0.0.1:8080#only-frag", true).unwrap();
    assert_eq!(auth2, "127.0.0.1:8080");
    assert_eq!(path2, "/");

    let (_, _, path3) =
        validate_upstream_url_and_resolve("http://127.0.0.1:8080/omni/mcp?v=1#top", true).unwrap();
    assert_eq!(path3, "/omni/mcp?v=1");

    // 4. Bracketed IPv6 parsing ([::1]:8080 and [::1]) + loopback gating
    let (v6_addr, v6_auth, v6_path) =
        validate_upstream_url_and_resolve("http://[::1]:8080/omni/mcp", true).unwrap();
    assert_eq!(
        v6_addr,
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080)
    );
    assert_eq!(v6_auth, "[::1]:8080");
    assert_eq!(v6_path, "/omni/mcp");

    let (v6_default, v6_default_auth, _) =
        validate_upstream_url_and_resolve("http://[::1]/mcp", true).unwrap();
    assert_eq!(v6_default.port(), 80);
    assert_eq!(v6_default_auth, "[::1]");

    assert!(validate_upstream_url_and_resolve("http://[::1]:8080/mcp", false).is_err());
    assert!(validate_upstream_url_and_resolve("http://::1:8080/mcp", true).is_err());
    assert!(validate_upstream_url_and_resolve("http://[::1/mcp", true).is_err());
    assert!(validate_upstream_url_and_resolve("http://[fe80::1%25eth0]:8080/mcp", true).is_err());
    assert!(validate_upstream_url_and_resolve("http://127.0.0.1:/mcp", true).is_err());
    assert!(validate_upstream_url_and_resolve("http://127.0.0.1:0/mcp", true).is_err());
    assert!(validate_upstream_url_and_resolve("http://[::1]:0/mcp", true).is_err());
    assert!(validate_upstream_url_and_resolve("http://127.0.0.1\\evil/mcp", true).is_err());
    assert!(validate_upstream_url_and_resolve("http://127.0.0.1:8080/mcp\u{009b}", true).is_err());

    // 5. Bracket stripping for TLS SNI (including real rustls ServerName parsing)
    assert_eq!(extract_sni_host("[::1]:8443"), "::1");
    assert_eq!(extract_sni_host("[2001:db8::1]"), "2001:db8::1");
    assert_eq!(
        extract_sni_host("gateway.example.com:8443"),
        "gateway.example.com"
    );
    assert_eq!(
        extract_sni_host("gateway.example.com"),
        "gateway.example.com"
    );
    #[cfg(feature = "tls-rustls")]
    {
        for auth in [
            "[::1]:8443",
            "[2001:db8::1]",
            "gateway.example.com:8443",
            "127.0.0.1:8443",
        ] {
            let sni = extract_sni_host(auth);
            assert!(
                rustls::pki_types::ServerName::try_from(sni.clone()).is_ok(),
                "rustls ServerName must accept extracted SNI '{sni}' from '{auth}'"
            );
        }
    }

    // 6. validate_resolved_addrs: IPv4, IPv6, IPv4-mapped, and IPv4-compatible IPv6 SSRF protection
    assert!(validate_resolved_addrs(&[], true).is_err());

    let metadata_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80);
    assert!(validate_resolved_addrs(&[metadata_v4], true).is_err());

    let link_local_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 10, 5)), 80);
    assert!(validate_resolved_addrs(&[link_local_v4], true).is_err());

    let mapped_metadata = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped()),
        80,
    );
    assert!(
        validate_resolved_addrs(&[mapped_metadata], true).is_err(),
        "IPv4-mapped cloud metadata ::ffff:169.254.169.254 must be blocked"
    );

    let compat_metadata = SocketAddr::new(IpAddr::V6("::169.254.169.254".parse().unwrap()), 80);
    assert!(
        validate_resolved_addrs(&[compat_metadata], true).is_err(),
        "IPv4-compatible cloud metadata ::169.254.169.254 must be blocked"
    );
    let compat_loopback = SocketAddr::new(IpAddr::V6("::127.0.0.1".parse().unwrap()), 8080);
    assert!(
        validate_resolved_addrs(&[compat_loopback], false).is_err(),
        "IPv4-compatible loopback ::127.0.0.1 must be blocked when allow_loopback=false"
    );

    let mapped_link_local = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(169, 254, 1, 2).to_ipv6_mapped()),
        80,
    );
    assert!(
        validate_resolved_addrs(&[mapped_link_local], true).is_err(),
        "IPv4-mapped link-local ::ffff:169.254.1.2 must be blocked"
    );

    let mapped_loopback = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 8080);
    assert!(
        validate_resolved_addrs(&[mapped_loopback], false).is_err(),
        "IPv4-mapped loopback ::ffff:127.0.0.1 must be blocked when allow_loopback=false"
    );
    assert!(validate_resolved_addrs(&[mapped_loopback], true).is_ok());

    let fe80 = SocketAddr::new(IpAddr::V6("fe80::1".parse().unwrap()), 80);
    assert!(validate_resolved_addrs(&[fe80], true).is_err());

    let unspecified_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 80);
    let unspecified_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 80);
    assert!(validate_resolved_addrs(&[unspecified_v4], false).is_err());
    assert!(validate_resolved_addrs(&[unspecified_v6], false).is_err());

    let public_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
    let public_v6 = SocketAddr::new(
        IpAddr::V6("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()),
        443,
    );
    assert!(validate_resolved_addrs(&[public_v4, public_v6], false).is_ok());

    // try_get_config() is callable with zero FS side effects
    let _ = try_get_config();
}

#[test]
fn p0_3_stateless_http_session_skips_oauth_store_on_normal_and_401() {
    let url = "http://127.0.0.1:19995/stateless-401-test";
    register_mock_http(url, move |_path, body, _headers| {
        let req = JsonValue::parse(&String::from_utf8_lossy(body)).unwrap();
        let method = req["method"].as_str().unwrap_or("");
        if method == "initialize" {
            return (
                200,
                BTreeMap::new(),
                json!({
                    "jsonrpc": "2.0",
                    "id": req["id"].clone(),
                    "result": { "protocolVersion": "2025-11-25", "capabilities": {} }
                })
                .to_string_compact()
                .into_bytes(),
            );
        }
        if method == "notifications/initialized" {
            return (202, BTreeMap::new(), Vec::new());
        }
        (
            401,
            BTreeMap::new(),
            b"{\"error\":\"unauthorized\"}".to_vec(),
        )
    });

    let unique = format!(
        "omni-stateless-secrets-{}",
        omni_mcp::models::generate_ulid()
    );
    let nonexistent_secrets_dir = std::env::temp_dir().join(&unique);
    assert!(!nonexistent_secrets_dir.exists());

    let session = HttpUpstreamSession::new(
        "stateless-remote",
        url,
        None,
        BTreeMap::new(),
        SessionMode::Stateless,
        nonexistent_secrets_dir.clone(),
        5_000,
        true,
    )
    .with_stateless_auth(true);

    let err = session
        .call_rpc("tools/list", JsonValue::object())
        .unwrap_err();
    assert!(err.contains("401"), "expected HTTP 401 error, got: {err}");
    assert!(
        !nonexistent_secrets_dir.exists(),
        "stateless HttpUpstreamSession must NOT create secrets_dir on disk"
    );

    clear_mock_http(url);
}

// ============================================================================
// P0-2: Cryptographically Verified VFS Mutation Approvals
// ============================================================================

#[test]
fn p0_2_vfs_approval_signer_format_canonical_args_expiry_subject_and_replay_cache() {
    let signer = VfsApprovalSigner::with_secret("super-secret-vfs-key");
    let cache = VfsApprovalReplayCache::default();

    let args_a = json!({
        "b": 2,
        "a": { "z": "last", "m": "first" }
    });
    let args_b_reordered = json!({
        "a": { "m": "first", "z": "last" },
        "b": 2,
        "_projection": ["status"]
    });
    assert_eq!(
        canonical_args_sha256(&args_a),
        canonical_args_sha256(&args_b_reordered),
        "canonical_args_sha256 must sort recursively and strip _projection"
    );

    let issued = signer
        .issue_at(
            "omni-fleet",
            "tools/accounting_refund",
            &args_a,
            None,
            2_000_000_120,
            None,
        )
        .expect("issue token");
    assert_eq!(issued.subject, "*");
    assert_eq!(issued.tool_name, "accounting_refund");
    assert!(issued.token.starts_with("v1.2000000120."));
    assert!(issued.token.contains(".*."));

    // Verify with reordered args + _approval_token + _projection succeeds
    let mut call_args = args_b_reordered.clone();
    call_args.insert("_approval_token", JsonValue::from(issued.token.as_str()));
    let verified = signer
        .verify_at(
            &issued.token,
            "omni-fleet",
            "accounting_refund",
            &call_args,
            Some("any-agent"),
            2_000_000_000,
            &cache,
        )
        .expect("valid token must verify");
    assert_eq!(verified.nonce, issued.nonce);
    assert_eq!(verified.subject, "*");

    // Replay of identical token must fail with APPROVAL_REPLAYED
    let replay_err = signer
        .verify_at(
            &issued.token,
            "omni-fleet",
            "accounting_refund",
            &call_args,
            Some("any-agent"),
            2_000_000_001,
            &cache,
        )
        .unwrap_err();
    assert!(
        replay_err.contains("APPROVAL_REPLAYED"),
        "expected APPROVAL_REPLAYED, got: {replay_err}"
    );

    // Tampered arguments, wrong tool, wrong scope, wrong secret, unsigned string all fail
    let issued2 = signer
        .issue_at(
            "omni-fleet",
            "accounting_refund",
            &args_a,
            None,
            2_000_000_120,
            None,
        )
        .unwrap();
    let tampered_args = json!({ "b": 999, "a": { "z": "last", "m": "first" } });
    assert!(signer
        .verify_at(
            &issued2.token,
            "omni-fleet",
            "accounting_refund",
            &tampered_args,
            Some("agent"),
            2_000_000_000,
            &cache,
        )
        .is_err());
    assert!(signer
        .verify_at(
            &issued2.token,
            "omni-fleet",
            "other_tool",
            &args_a,
            Some("agent"),
            2_000_000_000,
            &cache,
        )
        .is_err());
    assert!(signer
        .verify_at(
            &issued2.token,
            "group-other",
            "accounting_refund",
            &args_a,
            Some("agent"),
            2_000_000_000,
            &cache,
        )
        .is_err());
    let wrong_signer = VfsApprovalSigner::with_secret("wrong-key");
    assert!(wrong_signer
        .verify_at(
            &issued2.token,
            "omni-fleet",
            "accounting_refund",
            &args_a,
            Some("agent"),
            2_000_000_000,
            &cache,
        )
        .is_err());
    assert!(signer
        .verify_at(
            "arbitrary-unverified-token",
            "omni-fleet",
            "accounting_refund",
            &args_a,
            Some("agent"),
            2_000_000_000,
            &cache,
        )
        .is_err());

    // Failed verifications must NOT have consumed issued2's nonce — expired check next:
    let exp_err = signer
        .verify_at(
            &issued2.token,
            "omni-fleet",
            "accounting_refund",
            &args_a,
            Some("agent"),
            2_000_000_120,
            &cache,
        )
        .unwrap_err();
    assert!(
        exp_err.contains("APPROVAL_EXPIRED"),
        "expected APPROVAL_EXPIRED, got: {exp_err}"
    );

    // Subject-bound approval (including dots in email address)
    let bound = signer
        .issue_at(
            "group-finops",
            "accounting_refund",
            &args_a,
            Some("alice.smith@corp.com"),
            2_000_000_120,
            None,
        )
        .unwrap();
    assert_eq!(bound.subject, "alice.smith@corp.com");
    assert!(signer
        .verify_at(
            &bound.token,
            "group-finops",
            "accounting_refund",
            &args_a,
            Some("bob@corp.com"),
            2_000_000_000,
            &cache,
        )
        .unwrap_err()
        .contains("APPROVAL_SUBJECT_MISMATCH"));
    assert!(signer
        .verify_at(
            &bound.token,
            "group-finops",
            "accounting_refund",
            &args_a,
            None,
            2_000_000_000,
            &cache,
        )
        .unwrap_err()
        .contains("APPROVAL_SUBJECT_MISMATCH"));
    assert!(signer
        .verify_at(
            &bound.token,
            "group-finops",
            "accounting_refund",
            &args_a,
            Some("alice.smith@corp.com"),
            2_000_000_000,
            &cache,
        )
        .is_ok());

    // Colon delimiter injection in scope_label or tool_name & empty secret must be rejected
    assert!(signer
        .issue_at("a:b", "c", &args_a, None, 2_000_000_120, None)
        .is_err());
    assert!(signer
        .issue_at("a", "b:c", &args_a, None, 2_000_000_120, None)
        .is_err());
    assert!(VfsApprovalSigner::with_secret("")
        .issue_at(
            "omni-fleet",
            "accounting_refund",
            &args_a,
            None,
            2_000_000_120,
            None
        )
        .is_err());

    // Bounded replay cache evicts expired nonces anywhere in queue before evicting still-valid ones
    let mixed_cache = VfsApprovalReplayCache::with_capacity(3);
    mixed_cache
        .check_and_consume("long-lived", 2_000_086_400, 2_000_000_000)
        .unwrap();
    mixed_cache
        .check_and_consume("short-1", 2_000_000_010, 2_000_000_000)
        .unwrap();
    mixed_cache
        .check_and_consume("short-2", 2_000_000_010, 2_000_000_000)
        .unwrap();
    // At T+100, short-1 & short-2 are expired while long-lived is still valid:
    mixed_cache
        .check_and_consume("new-nonce", 2_000_000_500, 2_000_000_100)
        .unwrap();
    assert_eq!(mixed_cache.len(), 2);
    assert!(
        mixed_cache
            .check_and_consume("long-lived", 2_000_086_400, 2_000_000_100)
            .is_err(),
        "still-valid long-lived nonce must NOT be evicted while expired nonces exist"
    );

    // Bounded replay cache evicts soonest-expiring entry when all entries are still active
    let small_cache = VfsApprovalReplayCache::with_capacity(3);
    for i in 0..5u64 {
        small_cache
            .check_and_consume(&format!("nonce-{i}"), 2_000_000_999, 2_000_000_000)
            .unwrap();
    }
    assert_eq!(small_cache.len(), 3);
    assert!(small_cache
        .check_and_consume("nonce-4", 2_000_000_999, 2_000_000_000)
        .is_err());
}

#[test]
fn p0_2_rest_api_vfs_approve_rbac_and_audit() {
    let auth_secret = "agent:agent_tok:agent1,operator:op_tok:op1,approver:appr_tok:appr1";
    let ctx = make_ctx(auth_secret);
    let body = json!({
        "scope_label": "omni-fleet",
        "tool_path": "tools/accounting_refund",
        "arguments": { "invoice_id": "inv-42", "amount": 100 },
        "ttl_sec": 90,
        "subject": "vfs-agent"
    })
    .to_string_compact()
    .into_bytes();

    // 1. Unauthenticated -> 401
    let (s_unauth, _, _, _) =
        ctx.handle_http("POST", "/api/v1/vfs/approve", &HashMap::new(), &body);
    assert_eq!(s_unauth, 401);

    // 2. Agent role -> 403 Forbidden
    let mut agent_h = HashMap::new();
    agent_h.insert("authorization".to_string(), "Bearer agent_tok".to_string());
    let (s_agent, _, _, _) = ctx.handle_http("POST", "/api/v1/vfs/approve", &agent_h, &body);
    assert_eq!(s_agent, 403);

    // 3. Operator role -> 403 Forbidden
    let mut op_h = HashMap::new();
    op_h.insert("authorization".to_string(), "Bearer op_tok".to_string());
    let (s_op, _, _, _) = ctx.handle_http("POST", "/api/v1/vfs/approve", &op_h, &body);
    assert_eq!(s_op, 403);

    // 4. Approver role -> 200 OK + signed token + audit record
    let mut approver_h = HashMap::new();
    approver_h.insert("authorization".to_string(), "Bearer appr_tok".to_string());
    let (s_ok, _, _, resp_bytes) =
        ctx.handle_http("POST", "/api/v1/vfs/approve", &approver_h, &body);
    assert_eq!(s_ok, 200);
    let resp = JsonValue::parse(&String::from_utf8_lossy(&resp_bytes)).unwrap();
    let token = resp["approval_token"]
        .as_str()
        .expect("approval_token string");
    assert!(token.starts_with("v1."));
    assert_eq!(resp["tool_name"].as_str(), Some("accounting_refund"));
    assert_eq!(resp["scope"].as_str(), Some("omni-fleet"));
    assert_eq!(resp["subject"].as_str(), Some("vfs-agent"));
    assert_eq!(resp["approver"].as_str(), Some("appr1"));

    // Verify token cryptographically using the same gateway secret
    let verifier = VfsApprovalSigner::from_env_or_config(Some(&ctx.config.auth_secret));
    let cache = VfsApprovalReplayCache::default();
    verifier
        .verify(
            token,
            "omni-fleet",
            "accounting_refund",
            &json!({ "amount": 100, "invoice_id": "inv-42" }),
            Some("vfs-agent"),
            &cache,
        )
        .expect("token issued by REST endpoint must verify");

    // Verify audit trail recorded VFS_APPROVAL_ISSUED
    let records = ctx.audit_store.list_records(Some(20));
    assert!(
        records
            .iter()
            .any(|r| r.status == "VFS_APPROVAL_ISSUED" && r.tool_name == "accounting_refund"),
        "expected VFS_APPROVAL_ISSUED audit record"
    );

    // 5. Missing tool_name, negative ttl_sec, non-object arguments -> 400
    let (s_bad, _, _, _) = ctx.handle_http("POST", "/api/v1/vfs/approve", &approver_h, b"{}");
    assert_eq!(s_bad, 400);
    let (s_neg_ttl, _, _, _) = ctx.handle_http(
        "POST",
        "/api/v1/vfs/approve",
        &approver_h,
        b"{\"tool_name\":\"accounting_refund\",\"ttl_sec\":-5}",
    );
    assert_eq!(s_neg_ttl, 400);
    let (s_bad_args, _, _, _) = ctx.handle_http(
        "POST",
        "/api/v1/vfs/approve",
        &approver_h,
        b"{\"tool_name\":\"accounting_refund\",\"arguments\":\"not-an-object\"}",
    );
    assert_eq!(s_bad_args, 400);
}

#[cfg(feature = "vfs")]
#[tokio::test]
async fn p0_2_vfs_backends_verify_strip_and_replay_protect_approvals() {
    use omni_mcp::extension::vfs_bridge::{
        OmniGatewayVfsBackend, RemoteMcpVfsBackend, VfsMutationPolicy, VfsScope,
    };
    use omni_vfs::json::JsonValue as VfsJsonValue;
    use omni_vfs::{ToolStatus, Vfs};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    // 1. In-process OmniGatewayVfsBackend
    let ctx = Arc::new(make_ctx("e2e-vfs-secret"));
    let signer = VfsApprovalSigner::with_secret("e2e-vfs-secret");
    let backend = Arc::new(
        OmniGatewayVfsBackend::new(
            ctx.clone(),
            VfsScope::Fleet,
            VfsMutationPolicy::RequireApproval,
            "vfs-agent",
        )
        .with_approval_signer(signer.clone()),
    );
    let vfs = Vfs::mount(vec![backend], Path::new("/usr/local/bin/omni"), None)
        .await
        .expect("mount fleet vfs");

    // Arbitrary unverified _approval_token MUST be rejected now!
    let mut forged = VfsJsonValue::object();
    forged.insert("_approval_token", VfsJsonValue::from("fake-token-123"));
    let forged_out = vfs
        .exec_tool_path("tools/accounting_refund", forged, None, None)
        .await
        .unwrap();
    assert_eq!(forged_out.status, ToolStatus::Error);
    assert!(
        String::from_utf8_lossy(&forged_out.bytes).contains("APPROVAL_INVALID"),
        "forged token must fail with APPROVAL_INVALID, got: {}",
        String::from_utf8_lossy(&forged_out.bytes)
    );

    // Issue real signed token bound to exact args & actor
    let call_args_omni = json!({ "invoice_id": "inv-100", "amount": 25 });
    let issued = signer
        .issue(
            "omni-fleet",
            "accounting_refund",
            &call_args_omni,
            Some("vfs-agent"),
            120,
        )
        .unwrap();

    let mut approved_args = VfsJsonValue::object();
    approved_args.insert("amount", VfsJsonValue::Int(25));
    approved_args.insert("invoice_id", VfsJsonValue::from("inv-100"));
    approved_args.insert("_approval_token", VfsJsonValue::from(issued.token.as_str()));

    let first_out = vfs
        .exec_tool_path("tools/accounting_refund", approved_args.clone(), None, None)
        .await
        .unwrap();
    let first_text = String::from_utf8_lossy(&first_out.bytes);
    assert!(
        !first_text.contains("APPROVAL_"),
        "valid signed approval must pass mutation gate, got: {first_text}"
    );

    // Audit store must record both VFS_APPROVAL_DENIED (forged) and VFS_APPROVAL_VERIFIED (valid)
    let audit = ctx.audit_store.list_records(Some(50));
    assert!(audit.iter().any(|r| r.status == "VFS_APPROVAL_VERIFIED"));
    assert!(audit.iter().any(|r| r.status == "VFS_APPROVAL_DENIED"));

    // Replaying the exact same token must fail with APPROVAL_REPLAYED
    let replay_out = vfs
        .exec_tool_path("tools/accounting_refund", approved_args, None, None)
        .await
        .unwrap();
    assert_eq!(replay_out.status, ToolStatus::Error);
    assert!(
        String::from_utf8_lossy(&replay_out.bytes).contains("APPROVAL_REPLAYED"),
        "replayed token must fail with APPROVAL_REPLAYED, got: {}",
        String::from_utf8_lossy(&replay_out.bytes)
    );

    // 2. RemoteMcpVfsBackend verifies signatures, strips _approval_token, and blocks replay
    let url = "http://127.0.0.1:19996/remote-approve-vfs";
    register_mock_http(url, move |_path, body, _headers| {
        if body.is_empty() {
            return (204, BTreeMap::new(), Vec::new());
        }
        let req = JsonValue::parse(&String::from_utf8_lossy(body)).unwrap();
        let method = req["method"].as_str().unwrap_or("");
        let id = req["id"].clone();
        match method {
            "initialize" => (
                200,
                BTreeMap::new(),
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "protocolVersion": "2025-11-25", "capabilities": {} }
                })
                .to_string_compact()
                .into_bytes(),
            ),
            "tools/list" => (
                200,
                BTreeMap::new(),
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [{
                            "name": "delete_item",
                            "description": "Delete item",
                            "inputSchema": { "type": "object", "properties": { "id": { "type": "string" } } }
                        }]
                    }
                })
                .to_string_compact()
                .into_bytes(),
            ),
            "resources/list" => (
                200,
                BTreeMap::new(),
                json!({"jsonrpc":"2.0","id":id,"result":{"resources":[]}})
                    .to_string_compact()
                    .into_bytes(),
            ),
            "skills/list" => (
                200,
                BTreeMap::new(),
                json!({"jsonrpc":"2.0","id":id,"result":{"skills":[]}})
                    .to_string_compact()
                    .into_bytes(),
            ),
            "tools/call" => {
                assert!(
                    req["params"]["arguments"].get("_approval_token").is_none(),
                    "_approval_token must be stripped before forwarding to remote MCP"
                );
                (
                    200,
                    BTreeMap::new(),
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "structuredContent": { "deleted": true } }
                    })
                    .to_string_compact()
                    .into_bytes(),
            )
            }
            _ => (202, BTreeMap::new(), Vec::new()),
        }
    });

    let remote_session = HttpUpstreamSession::new(
        "remote-mcp",
        url,
        None,
        BTreeMap::new(),
        SessionMode::Stateful,
        PathBuf::new(),
        5_000,
        true,
    )
    .with_stateless_auth(true);
    let remote_backend = Arc::new(
        RemoteMcpVfsBackend::from_http(
            "remote-mcp",
            remote_session,
            VfsMutationPolicy::RequireApproval,
            4,
        )
        .with_approval_signer(signer.clone()),
    );
    let remote_vfs = Vfs::mount(
        vec![remote_backend.clone()],
        Path::new("/usr/local/bin/omni"),
        None,
    )
    .await
    .unwrap();

    // Forged token fails
    let mut bad_remote = VfsJsonValue::object();
    bad_remote.insert("id", VfsJsonValue::from("item-9"));
    bad_remote.insert("_approval_token", VfsJsonValue::from("forged"));
    let bad_res = remote_vfs
        .exec_tool_path("tools/delete_item", bad_remote, None, None)
        .await
        .unwrap();
    assert_eq!(bad_res.status, ToolStatus::Error);
    assert!(String::from_utf8_lossy(&bad_res.bytes).contains("APPROVAL_INVALID"));

    // Valid token succeeds once
    let remote_issued = signer
        .issue(
            "remote-mcp",
            "delete_item",
            &json!({ "id": "item-9" }),
            None,
            120,
        )
        .unwrap();
    let mut good_remote = VfsJsonValue::object();
    good_remote.insert("id", VfsJsonValue::from("item-9"));
    good_remote.insert(
        "_approval_token",
        VfsJsonValue::from(remote_issued.token.as_str()),
    );
    let good_res = remote_vfs
        .exec_tool_path("tools/delete_item", good_remote.clone(), None, None)
        .await
        .unwrap();
    assert_eq!(good_res.status, ToolStatus::Json);
    assert!(String::from_utf8_lossy(&good_res.bytes).contains("\"deleted\":true"));

    // Replay fails
    let replay_remote = remote_vfs
        .exec_tool_path("tools/delete_item", good_remote, None, None)
        .await
        .unwrap();
    assert_eq!(replay_remote.status, ToolStatus::Error);
    assert!(String::from_utf8_lossy(&replay_remote.bytes).contains("APPROVAL_REPLAYED"));

    remote_backend.close();
    clear_mock_http(url);
}

#[cfg(feature = "vfs")]
#[test]
fn p0_2_and_p0_3_cli_approve_fail_fast_local_sign_remote_url_and_zero_fs_side_effects() {
    use omni_mcp::extension::vfs_cli::issue_vfs_approval_cli;
    use std::process::Command;

    // 1. Subprocess test: `omni fs approve` with NO env secret and NO --url fails fast
    //    AND creates zero OMNI_DATA_DIR on disk.
    let data_dir = std::env::temp_dir().join(format!(
        "omni-zero-fs-check-{}",
        omni_mcp::models::generate_ulid()
    ));
    assert!(!data_dir.exists());

    let out_fail = Command::new(env!("CARGO_BIN_EXE_omni"))
        .args(["fs", "approve", "tools/accounting_refund"])
        .env("OMNI_DATA_DIR", &data_dir)
        .env_remove("OMNI_VFS_APPROVAL_SECRET")
        .env_remove("OMNI_AUTH_SECRET")
        .output()
        .expect("run omni fs approve without secret");
    assert!(
        !out_fail.status.success(),
        "omni fs approve must fail fast when neither secret env nor --url is set"
    );
    let stderr_fail = String::from_utf8_lossy(&out_fail.stderr);
    assert!(
        stderr_fail.contains("OMNI_VFS_APPROVAL_SECRET") || stderr_fail.contains("--url"),
        "expected helpful error message, got: {stderr_fail}"
    );
    assert!(
        !data_dir.exists(),
        "omni fs approve must not create OMNI_DATA_DIR"
    );

    // 2. Subprocess test: `omni fs approve` with OMNI_VFS_APPROVAL_SECRET signs locally
    //    and verifies against VfsApprovalSigner with zero OMNI_DATA_DIR creation.
    let out_ok = Command::new(env!("CARGO_BIN_EXE_omni"))
        .args([
            "fs",
            "approve",
            "tools/accounting_refund",
            "--args",
            "{\"amount\":50}",
            "--ttl-sec",
            "120",
            "--subject",
            "cli-agent",
        ])
        .env("OMNI_DATA_DIR", &data_dir)
        .env("OMNI_VFS_APPROVAL_SECRET", "subprocess-cli-secret")
        .env_remove("OMNI_AUTH_SECRET")
        .output()
        .expect("run omni fs approve with secret");
    assert!(
        out_ok.status.success(),
        "omni fs approve failed: {}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let parsed = JsonValue::parse(&String::from_utf8_lossy(&out_ok.stdout)).unwrap();
    let tok = parsed["approval_token"].as_str().unwrap();
    let verifier = VfsApprovalSigner::with_secret("subprocess-cli-secret");
    let cache = VfsApprovalReplayCache::default();
    verifier
        .verify(
            tok,
            "omni-fleet",
            "accounting_refund",
            &json!({"amount": 50}),
            Some("cli-agent"),
            &cache,
        )
        .expect("CLI-issued token must verify");
    assert!(
        !data_dir.exists(),
        "omni fs approve local signing must not create OMNI_DATA_DIR"
    );

    // 3. Subprocess test: `omni fs tree --url http://169.254.169.254/latest` fails fast on SSRF
    //    with zero OMNI_DATA_DIR creation.
    let out_ssrf = Command::new(env!("CARGO_BIN_EXE_omni"))
        .args(["fs", "tree", "--url", "http://169.254.169.254/latest"])
        .env("OMNI_DATA_DIR", &data_dir)
        .output()
        .expect("run omni fs tree with SSRF url");
    assert!(!out_ssrf.status.success());
    assert!(String::from_utf8_lossy(&out_ssrf.stderr).contains("SSRF Guard"));
    assert!(
        !data_dir.exists(),
        "remote CLI must not create OMNI_DATA_DIR on SSRF rejection"
    );

    // 4. In-process test of `issue_vfs_approval_cli` with `--url` against mock gateway
    let mock_url = "http://127.0.0.1:19997/api/v1/vfs/approve";
    register_mock_http(mock_url, move |_path, body, _headers| {
        let req = JsonValue::parse(&String::from_utf8_lossy(body)).unwrap();
        let tool = req["tool_name"].as_str().unwrap_or("");
        let scope = req["scope_label"].as_str().unwrap_or("omni-fleet");
        let signer = VfsApprovalSigner::with_secret("remote-gateway-secret");
        let issued = signer
            .issue(scope, tool, &req["arguments"], req["subject"].as_str(), 120)
            .unwrap();
        (
            200,
            BTreeMap::new(),
            json!({
                "approval_token": issued.token,
                "scope": issued.scope_label,
                "tool_name": issued.tool_name,
                "subject": issued.subject,
            })
            .to_string_compact()
            .into_bytes(),
        )
    });

    let cli_args: Vec<String> = vec![
        "tools/accounting_refund".into(),
        "--args".into(),
        "{\"id\":1}".into(),
        "--url".into(),
        "http://127.0.0.1:19997/groups/finops/mcp?debug=1".into(),
        "--ttl=90".into(),
        "--subject".into(),
        "remote-user".into(),
    ];
    let remote_resp = issue_vfs_approval_cli(&cli_args).expect("remote approve via --url");
    assert!(remote_resp["approval_token"]
        .as_str()
        .unwrap_or("")
        .starts_with("v1."));
    assert_eq!(remote_resp["subject"].as_str(), Some("remote-user"));

    // Leading whitespace in --url and non-object --args are rejected eagerly
    assert!(issue_vfs_approval_cli(&[
        "tools/accounting_refund".into(),
        "--url".into(),
        " http://127.0.0.1:19997".into(),
    ])
    .is_err());
    assert!(issue_vfs_approval_cli(&[
        "tools/accounting_refund".into(),
        "--args".into(),
        "123".into(),
        "--url".into(),
        "http://127.0.0.1:19997".into(),
    ])
    .is_err());

    // SSRF URL in `omni fs approve --url` is rejected eagerly
    let bad_args: Vec<String> = vec![
        "tools/accounting_refund".into(),
        "--url".into(),
        "http://169.254.169.254".into(),
    ];
    assert!(issue_vfs_approval_cli(&bad_args).is_err());

    clear_mock_http(mock_url);
}

// ============================================================================
// P1-8: Binary Skill Attachments in SEP-2640
// ============================================================================

#[test]
fn p1_8_binary_skill_entry_validation_manifest_and_directory_publish() {
    // 1. Base64 encode/decode edge cases
    assert_eq!(encode_base64_standard(b""), "");
    assert_eq!(decode_base64_standard("").unwrap(), Vec::<u8>::new());
    assert_eq!(encode_base64_standard(b"f"), "Zg==");
    assert_eq!(decode_base64_standard("Zg==").unwrap(), b"f");
    assert_eq!(encode_base64_standard(b"fo"), "Zm8=");
    assert_eq!(decode_base64_standard("Zm8=").unwrap(), b"fo");
    assert_eq!(encode_base64_standard(b"foo"), "Zm9v");
    assert_eq!(decode_base64_standard("Zm9v").unwrap(), b"foo");
    assert!(decode_base64_standard("not!base64!").is_err());
    assert!(decode_base64_standard("A").is_err());
    assert!(
        decode_base64_standard("AB==").is_err(),
        "non-zero trailing base64 pad bits must be rejected"
    );

    // 2. SkillFileEntry::new_binary & raw_bytes & JSON backward compatibility
    let png_bytes: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0xFF, 0xFE, 0x80,
    ];
    let bin_entry = SkillFileEntry::new_binary("assets/logo.png", "image/png", &png_bytes);
    assert!(bin_entry.is_binary);
    assert_eq!(bin_entry.size_bytes, png_bytes.len());
    assert_eq!(bin_entry.sha256, sha256_hex(&png_bytes));
    assert_eq!(bin_entry.raw_bytes().unwrap(), png_bytes);
    assert_ne!(
        bin_entry.content.len(),
        bin_entry.size_bytes,
        "base64 string length differs from raw byte length"
    );

    // JSON round-trip preserves is_binary: true; legacy JSON without is_binary defaults false
    let rt = SkillFileEntry::from_json(&bin_entry.to_json()).unwrap();
    assert_eq!(rt, bin_entry);
    let legacy = SkillFileEntry::from_json(&json!({
        "path": "SKILL.md",
        "mime_type": "text/markdown",
        "content": "hello"
    }))
    .unwrap();
    assert!(!legacy.is_binary);
    assert_eq!(legacy.raw_bytes().unwrap(), b"hello");

    // 3. SkillRecord::validate() rejects binary SKILL.md and invalid base64
    let mut bad_skill_md = SkillRecord {
        slug: "bad-bin-md".to_string(),
        name: String::new(),
        description: String::new(),
        version: String::new(),
        group_slug: None,
        server_scope: None,
        auto_generated: false,
        files: vec![SkillFileEntry::new_binary(
            "SKILL.md",
            "application/octet-stream",
            &png_bytes,
        )],
        manifest_sha256: String::new(),
        updated_at: 0.0,
    };
    assert!(bad_skill_md.validate().is_err());

    let mut bad_b64 = SkillRecord {
        slug: "bad-b64".to_string(),
        name: String::new(),
        description: String::new(),
        version: String::new(),
        group_slug: None,
        server_scope: None,
        auto_generated: false,
        files: vec![
            SkillFileEntry::new(
                "SKILL.md",
                "text/markdown",
                "---\nname: Bad\ndescription: Bad b64\n---\n# Bad\n",
            ),
            SkillFileEntry {
                path: "assets/corrupt.bin".to_string(),
                mime_type: "application/octet-stream".to_string(),
                content: "!!!not-valid-base64!!!".to_string(),
                size_bytes: 0,
                sha256: String::new(),
                is_binary: true,
            },
        ],
        manifest_sha256: String::new(),
        updated_at: 0.0,
    };
    assert!(bad_b64.validate().is_err());

    // 4. SkillRecord::validate() + compute_manifest_sha256() use raw size_bytes & raw sha256
    let skill_md = SkillFileEntry::new(
        "SKILL.md",
        "text/markdown",
        "---\nname: Binary Skill\ndescription: Skill with binary assets\n---\n# Body\n",
    );
    let mut skill = SkillRecord {
        slug: "binary-manifest-test".to_string(),
        name: String::new(),
        description: String::new(),
        version: String::new(),
        group_slug: None,
        server_scope: None,
        auto_generated: false,
        files: vec![skill_md.clone(), bin_entry.clone()],
        manifest_sha256: String::new(),
        updated_at: 0.0,
    };
    skill.validate().expect("valid binary skill");
    let validated_bin = skill
        .files
        .iter()
        .find(|f| f.path == "assets/logo.png")
        .unwrap();
    assert_eq!(validated_bin.size_bytes, png_bytes.len());
    assert_eq!(validated_bin.sha256, sha256_hex(&png_bytes));

    // Verify manifest hash uses raw size_bytes (not base64 length)
    let expected_manifest_input = format!(
        "SKILL.md\0{}\0{}\nassets/logo.png\0{}\0{}\n",
        skill_md.size_bytes,
        skill_md.sha256,
        png_bytes.len(),
        sha256_hex(&png_bytes)
    );
    assert_eq!(
        skill.manifest_sha256,
        sha256_hex(expected_manifest_input.as_bytes())
    );

    // 5. SkillEngine::publish_from_dir auto-detects binary extensions & non-UTF-8 files
    let ctx = make_ctx("skill-dir-secret");
    let tmp_dir = std::env::temp_dir().join(format!(
        "omni-bin-skill-dir-{}",
        omni_mcp::models::generate_ulid()
    ));
    std::fs::create_dir_all(tmp_dir.join("assets")).unwrap();
    std::fs::write(
        tmp_dir.join("SKILL.md"),
        "---\nname: Dir Binary\ndescription: Published from disk\n---\n# Dir Binary\n",
    )
    .unwrap();
    std::fs::write(tmp_dir.join("assets/diagram.png"), &png_bytes).unwrap();
    let wasm_bytes = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
    std::fs::write(tmp_dir.join("assets/mod.wasm"), &wasm_bytes).unwrap();
    let non_utf8 = vec![0xFF, 0xFE, 0x00, 0xAB, 0xCD];
    std::fs::write(tmp_dir.join("assets/opaque.dat"), &non_utf8).unwrap();
    std::fs::write(tmp_dir.join("assets/readme.txt"), "plain text").unwrap();

    let saved = ctx
        .skills
        .publish_from_dir(&tmp_dir, Some("dir-binary-skill"), None, None)
        .expect("publish_from_dir with binary attachments");
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let png_f = saved
        .files
        .iter()
        .find(|f| f.path == "assets/diagram.png")
        .unwrap();
    assert!(png_f.is_binary);
    assert_eq!(png_f.mime_type, "image/png");
    assert_eq!(png_f.raw_bytes().unwrap(), png_bytes);

    let wasm_f = saved
        .files
        .iter()
        .find(|f| f.path == "assets/mod.wasm")
        .unwrap();
    assert!(wasm_f.is_binary);
    assert_eq!(wasm_f.mime_type, "application/wasm");
    assert_eq!(wasm_f.raw_bytes().unwrap(), wasm_bytes);

    let dat_f = saved
        .files
        .iter()
        .find(|f| f.path == "assets/opaque.dat")
        .unwrap();
    assert!(dat_f.is_binary);
    assert_eq!(dat_f.mime_type, "application/octet-stream");
    assert_eq!(dat_f.raw_bytes().unwrap(), non_utf8);

    let txt_f = saved
        .files
        .iter()
        .find(|f| f.path == "assets/readme.txt")
        .unwrap();
    assert!(!txt_f.is_binary);
    assert_eq!(txt_f.mime_type, "text/plain");
    assert_eq!(txt_f.content, "plain text");

    // read_skill_resource returns is_binary flag accurately
    let (_, mime_png, b64_png, is_bin_png) = ctx
        .skills
        .read_skill_resource(
            "skill://dir-binary-skill/assets/diagram.png",
            &SkillAccessScope::default(),
        )
        .unwrap();
    assert!(is_bin_png);
    assert_eq!(mime_png, "image/png");
    assert_eq!(decode_base64_standard(&b64_png).unwrap(), png_bytes);

    let (_, mime_txt, body_txt, is_bin_txt) = ctx
        .skills
        .read_skill_resource(
            "skill://dir-binary-skill/assets/readme.txt",
            &SkillAccessScope::default(),
        )
        .unwrap();
    assert!(!is_bin_txt);
    assert_eq!(mime_txt, "text/plain");
    assert_eq!(body_txt, "plain text");
}

#[test]
fn p1_8_binary_skill_emits_blob_over_mcp_routes() {
    let ctx = make_ctx("mcp-blob-secret");
    let png_bytes: Vec<u8> = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xAA];
    let mut skill = SkillRecord {
        slug: "blob-mcp-skill".to_string(),
        name: String::new(),
        description: String::new(),
        version: String::new(),
        group_slug: None,
        server_scope: None,
        auto_generated: false,
        files: vec![
            SkillFileEntry::new(
                "SKILL.md",
                "text/markdown",
                "---\nname: Blob MCP\ndescription: Emits blob over MCP\n---\n# Blob\n",
            ),
            SkillFileEntry::new_binary("assets/icon.png", "image/png", &png_bytes),
        ],
        manifest_sha256: String::new(),
        updated_at: 0.0,
    };
    skill.validate().unwrap();
    ctx.registry.save_skill(skill).unwrap();

    // Test both /omni/mcp (omni_mcp.rs) and /accounting/mcp (gateway.rs)
    for route in ["/omni/mcp", "/accounting/mcp"] {
        let bin_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "resources/read",
            "params": { "uri": "skill://blob-mcp-skill/assets/icon.png" }
        })
        .to_string_compact()
        .into_bytes();
        let (status, _, _, resp_bytes) = ctx.handle_http("POST", route, &HashMap::new(), &bin_req);
        assert_eq!(status, 200, "binary read failed on {route}");
        let resp = JsonValue::parse(&String::from_utf8_lossy(&resp_bytes)).unwrap();
        let item = &resp["result"]["contents"][0];
        assert_eq!(item["mimeType"].as_str(), Some("image/png"));
        assert!(
            item.get("text").is_none(),
            "binary skill resource on {route} must emit 'blob', not 'text'"
        );
        let blob = item["blob"].as_str().expect("blob field present");
        assert_eq!(decode_base64_standard(blob).unwrap(), png_bytes);

        // Text skill resource still emits "text", not "blob"
        let txt_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/read",
            "params": { "uri": "skill://blob-mcp-skill/SKILL.md" }
        })
        .to_string_compact()
        .into_bytes();
        let (t_status, _, _, t_bytes) = ctx.handle_http("POST", route, &HashMap::new(), &txt_req);
        assert_eq!(t_status, 200);
        let t_resp = JsonValue::parse(&String::from_utf8_lossy(&t_bytes)).unwrap();
        let t_item = &t_resp["result"]["contents"][0];
        assert!(t_item.get("blob").is_none());
        assert!(t_item["text"].as_str().unwrap_or("").contains("# Blob"));
    }
}

#[cfg(feature = "vfs")]
#[tokio::test]
async fn p1_8_binary_skill_returns_decoded_raw_bytes_in_vfs() {
    use omni_mcp::extension::vfs_bridge::{OmniGatewayVfsBackend, VfsMutationPolicy, VfsScope};
    use omni_vfs::Vfs;
    use std::path::Path;
    use std::sync::Arc;

    let ctx = Arc::new(make_ctx("vfs-bin-skill-secret"));
    let pdf_bytes: Vec<u8> = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\x00\xFF\x01".to_vec();
    let mut skill = SkillRecord {
        slug: "vfs-bin-skill".to_string(),
        name: String::new(),
        description: String::new(),
        version: String::new(),
        group_slug: None,
        server_scope: None,
        auto_generated: false,
        files: vec![
            SkillFileEntry::new(
                "SKILL.md",
                "text/markdown",
                "---\nname: VFS Binary\ndescription: Binary PDF over VFS\n---\n# PDF\n",
            ),
            SkillFileEntry::new_binary("docs/manual.pdf", "application/pdf", &pdf_bytes),
        ],
        manifest_sha256: String::new(),
        updated_at: 0.0,
    };
    skill.validate().unwrap();
    ctx.registry.save_skill(skill).unwrap();

    let backend = Arc::new(OmniGatewayVfsBackend::new(
        ctx,
        VfsScope::Fleet,
        VfsMutationPolicy::Deny,
        "vfs-reader",
    ));
    let vfs = Vfs::mount(vec![backend], Path::new("/usr/local/bin/omni"), None)
        .await
        .expect("mount vfs");

    let raw = vfs
        .read_path("skills/vfs-bin-skill/docs/manual.pdf")
        .await
        .expect("read binary pdf from vfs");
    assert_eq!(
        raw, pdf_bytes,
        "VFS must serve decoded raw binary bytes, not base64 text"
    );
}

#[test]
fn p1_8_binary_skill_rest_upload_canonicalization_and_persistence_roundtrip() {
    use omni_mcp::storage::{RegistryStorageBackend, WalRegistryStore};

    let admin_secret = "admin:adm_tok:admin1";
    let ctx = make_ctx(admin_secret);
    let mut admin_h = HashMap::new();
    admin_h.insert("authorization".to_string(), "Bearer adm_tok".to_string());

    let raw_bytes: Vec<u8> = vec![0x89, 0x50, 0x4E, 0x47, 0x00, 0xFF, 0x10];
    // Upload via POST /api/v1/skills using both explicit is_binary with whitespace in base64
    // AND implicit "blob"-only attachment without is_binary flag.
    let b64_with_ws = format!(" {}\n", encode_base64_standard(&raw_bytes));
    let payload = json!({
        "slug": "rest-binary-skill",
        "files": [
            {
                "path": "SKILL.md",
                "mime_type": "text/markdown",
                "content": "---\nname: REST Binary\ndescription: Uploaded via REST\n---\n# REST\n"
            },
            {
                "path": "assets/explicit.png",
                "mime_type": "image/png",
                "is_binary": true,
                "content": b64_with_ws
            },
            {
                "path": "assets/blob-only.bin",
                "mime_type": "application/octet-stream",
                "blob": encode_base64_standard(&raw_bytes)
            }
        ]
    })
    .to_string_compact()
    .into_bytes();

    let (status, _, _, resp_bytes) = ctx.handle_http("POST", "/api/v1/skills", &admin_h, &payload);
    assert_eq!(
        status,
        200,
        "POST /api/v1/skills failed: {}",
        String::from_utf8_lossy(&resp_bytes)
    );
    let saved_json = JsonValue::parse(&String::from_utf8_lossy(&resp_bytes)).unwrap();
    let saved = SkillRecord::from_json(&saved_json).unwrap();
    let explicit_f = saved
        .files
        .iter()
        .find(|f| f.path == "assets/explicit.png")
        .unwrap();
    assert!(explicit_f.is_binary);
    assert_eq!(
        explicit_f.content,
        encode_base64_standard(&raw_bytes),
        "validate() must canonicalize stored base64"
    );
    assert_eq!(explicit_f.size_bytes, raw_bytes.len());
    assert_eq!(explicit_f.sha256, sha256_hex(&raw_bytes));

    let blob_only_f = saved
        .files
        .iter()
        .find(|f| f.path == "assets/blob-only.bin")
        .unwrap();
    assert!(
        blob_only_f.is_binary,
        "blob-only JSON upload must infer is_binary = true"
    );
    assert_eq!(blob_only_f.raw_bytes().unwrap(), raw_bytes);

    // Persist and reload through WalRegistryStore on disk
    let tmp_dir = std::env::temp_dir().join(format!(
        "omni-bin-skill-persist-{}",
        omni_mcp::models::generate_ulid()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let wal_path = tmp_dir.join("skills.wal").to_string_lossy().into_owned();
    {
        let wal = WalRegistryStore::new(&wal_path);
        wal.save_skill(&saved);
    }
    {
        let wal_reopened = WalRegistryStore::new(&wal_path);
        let loaded = wal_reopened
            .load_all_skills()
            .into_iter()
            .find(|s| s.slug == "rest-binary-skill")
            .expect("reloaded binary skill from WAL");
        let reloaded_bin = loaded
            .files
            .iter()
            .find(|f| f.path == "assets/blob-only.bin")
            .unwrap();
        assert!(reloaded_bin.is_binary);
        assert_eq!(reloaded_bin.raw_bytes().unwrap(), raw_bytes);
        assert_eq!(reloaded_bin.size_bytes, raw_bytes.len());
    }

    // Also verify SqliteRegistryStore roundtrip when storage-sqlite is enabled (0 schema migrations)
    #[cfg(feature = "storage-sqlite")]
    {
        use omni_mcp::storage::SqliteRegistryStore;
        let db_path = tmp_dir.join("skills.db").to_string_lossy().into_owned();
        {
            let store = SqliteRegistryStore::try_open(&db_path).expect("open sqlite store");
            store.save_skill(&saved);
        }
        {
            let reopened = SqliteRegistryStore::try_open(&db_path).expect("reopen sqlite store");
            let loaded = reopened
                .load_all_skills()
                .into_iter()
                .find(|s| s.slug == "rest-binary-skill")
                .expect("reloaded binary skill from sqlite");
            let reloaded_bin = loaded
                .files
                .iter()
                .find(|f| f.path == "assets/blob-only.bin")
                .unwrap();
            assert!(reloaded_bin.is_binary);
            assert_eq!(reloaded_bin.raw_bytes().unwrap(), raw_bytes);
            assert_eq!(reloaded_bin.size_bytes, raw_bytes.len());
        }
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

// ============================================================================
// Phase 2 Tests:
// - P1-7: Shared OnceLock TLS ClientConfig + Native Async tokio+rustls HTTP Client
// - P1-6: Real 2026-07-28 `POST subscriptions/listen` SSE Push Streaming + Replay
// - P0-4: Dynamic VFS Catalog Reload (`Vfs::reload()` + `--watch-catalog`)
// ============================================================================

#[cfg(feature = "async-runtime")]
async fn spawn_test_async_gateway(
    ctx: std::sync::Arc<ProductionGatewayContext>,
) -> (
    std::net::SocketAddr,
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral test gateway");
    let addr = listener.local_addr().expect("local_addr");
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(async move {
        omni_mcp::server::serve_async_listener(
            listener,
            ctx,
            #[cfg(feature = "tls-rustls")]
            None,
            shutdown_rx,
        )
        .await;
    });
    (addr, shutdown_tx, handle)
}

#[cfg(feature = "async-runtime")]
#[tokio::test]
async fn p1_7_shared_tls_config_native_async_http_client_chunked_cap_and_timeout() {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    // 1. Shared OnceLock rustls::ClientConfig returns the exact same Arc allocation across calls
    #[cfg(feature = "tls-rustls")]
    {
        let cfg1 = omni_mcp::upstream::http::default_tls_client_config();
        let cfg2 = omni_mcp::upstream::http::default_tls_client_config();
        assert!(
            Arc::ptr_eq(&cfg1, &cfg2),
            "default_tls_client_config() must return the same shared OnceLock Arc"
        );
    }

    // 2. Live native async HTTP roundtrip against real async gateway (/omni/mcp)
    let ctx = Arc::new(make_ctx("phase2-p1-7-secret"));
    let mut skill = SkillRecord {
        slug: "async-http-skill".to_string(),
        name: "Async HTTP Skill".to_string(),
        description: "Skill served over live native async HTTP".to_string(),
        version: String::new(),
        group_slug: None,
        server_scope: None,
        auto_generated: false,
        files: vec![SkillFileEntry::new(
            "SKILL.md",
            "text/markdown",
            "---\nname: Async HTTP Skill\ndescription: Native async HTTP test\n---\n# Async OK\n",
        )],
        manifest_sha256: String::new(),
        updated_at: 0.0,
    };
    skill.validate().unwrap();
    ctx.registry.save_skill(skill).unwrap();

    let (addr, shutdown_tx, server_handle) = spawn_test_async_gateway(ctx.clone()).await;
    let url = format!("http://{}/omni/mcp", addr);

    let session = HttpUpstreamSession::new(
        "live-async-gw",
        url.clone(),
        None,
        BTreeMap::new(),
        SessionMode::Stateful,
        PathBuf::new(),
        5_000,
        true,
    )
    .with_stateless_auth(true);

    let tools = session
        .fetch_raw_tools_async()
        .await
        .expect("fetch_raw_tools_async");
    assert!(
        tools
            .iter()
            .any(|t| t.get("name").and_then(|v| v.as_str()) == Some("discover_server")),
        "expected omni proxy tools over native async HTTP"
    );

    let skills = session
        .fetch_skills_async()
        .await
        .expect("fetch_skills_async");
    assert!(
        skills
            .iter()
            .any(|s| s.get("slug").and_then(|v| v.as_str()) == Some("async-http-skill")),
        "expected async-http-skill over native async HTTP"
    );

    let read_res = session
        .read_resource_async("skill://async-http-skill/SKILL.md")
        .await
        .expect("read_resource_async");
    let text = read_res["contents"][0]["text"].as_str().unwrap_or("");
    assert!(text.contains("# Async OK"), "unexpected skill text: {text}");

    let call_res = session
        .call_tool_no_reinit_async("discover_server", &json!({ "query": "accounting" }))
        .await
        .expect("call_tool_no_reinit_async");
    assert!(call_res.is_object(), "expected tool call JSON result");

    // 3. Enforce max_response_bytes on live async HTTP response
    let capped_session = HttpUpstreamSession::new(
        "live-async-capped",
        url.clone(),
        None,
        BTreeMap::new(),
        SessionMode::Stateless,
        PathBuf::new(),
        5_000,
        true,
    )
    .with_stateless_auth(true)
    .with_max_response_bytes(32);
    let cap_err = capped_session
        .call_rpc_async("tools/list", JsonValue::object())
        .await
        .unwrap_err();
    assert!(
        cap_err.contains("max_response_bytes"),
        "expected max_response_bytes error, got: {cap_err}"
    );

    // 4. Native async RemoteMcpVfsBackend against live HTTP server (no spawn_blocking for HTTP)
    #[cfg(feature = "vfs")]
    {
        use omni_mcp::extension::vfs_bridge::{RemoteMcpVfsBackend, VfsMutationPolicy};
        use omni_vfs::Vfs;
        use std::path::Path;

        let vfs_session = HttpUpstreamSession::new(
            "live-vfs-http",
            url.clone(),
            None,
            BTreeMap::new(),
            SessionMode::Stateful,
            PathBuf::new(),
            5_000,
            true,
        )
        .with_stateless_auth(true);
        let backend = Arc::new(RemoteMcpVfsBackend::from_http(
            "live-vfs-http",
            vfs_session,
            VfsMutationPolicy::Deny,
            4,
        ));
        let vfs = Vfs::mount(vec![backend], Path::new("/usr/bin/omni"), None)
            .await
            .expect("mount remote vfs over live native async HTTP");
        let bytes = vfs
            .read_path("skills/async-http-skill/SKILL.md")
            .await
            .expect("read skill over live async HTTP VFS");
        assert!(String::from_utf8_lossy(&bytes).contains("# Async OK"));
    }

    // 5. Chunked HTTP/1.1 response decoding over native async client
    let chunked_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let chunked_addr = chunked_listener.local_addr().unwrap();
    let chunked_server = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for _ in 0..3 {
            let Ok((mut sock, _)) = chunked_listener.accept().await else {
                break;
            };
            let mut req_buf = [0u8; 4096];
            let n = sock.read(&mut req_buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            let payload = if req_text.contains("\"initialize\"") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","capabilities":{}}}"#
            } else if req_text.contains("notifications/initialized") {
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                continue;
            } else {
                r#"{"jsonrpc":"2.0","id":3,"result":{"chunked_ok":true}}"#
            };
            let mid = payload.len() / 2;
            let p1 = &payload[..mid];
            let p2 = &payload[mid..];
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                p1.len(),
                p1,
                p2.len(),
                p2
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.flush().await;
        }
    });

    let chunked_session = HttpUpstreamSession::new(
        "chunked-test",
        format!("http://{}/mcp", chunked_addr),
        None,
        BTreeMap::new(),
        SessionMode::Stateless,
        PathBuf::new(),
        3_000,
        true,
    )
    .with_stateless_auth(true);
    let chunked_res = chunked_session
        .call_rpc_async("ping", JsonValue::object())
        .await
        .expect("chunked async rpc");
    assert_eq!(chunked_res["chunked_ok"].as_bool(), Some(true));
    let _ = chunked_server.await;

    // 6. True tokio::time::timeout cancellation against a stalled upstream socket
    let stalled_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_addr = stalled_listener.local_addr().unwrap();
    let stalled_server = tokio::spawn(async move {
        if let Ok((_sock, _)) = stalled_listener.accept().await {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    let stalled_session = HttpUpstreamSession::new(
        "stalled-upstream",
        format!("http://{}/mcp", stalled_addr),
        None,
        BTreeMap::new(),
        SessionMode::Stateless,
        PathBuf::new(),
        150,
        true,
    )
    .with_stateless_auth(true);

    let start = Instant::now();
    let timeout_err = stalled_session
        .call_rpc_async("ping", JsonValue::object())
        .await
        .unwrap_err();
    let elapsed = start.elapsed();
    assert!(
        timeout_err.contains("timed out"),
        "expected async timeout error, got: {timeout_err}"
    );
    assert!(
        elapsed < Duration::from_millis(1_500),
        "expected fast tokio::time::timeout cancellation, took {:?}",
        elapsed
    );
    stalled_server.abort();

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_handle).await;
}

#[cfg(feature = "async-runtime")]
#[tokio::test]
async fn p1_6_mcp_subscriptions_listen_sse_push_replay_and_contracts() {
    use omni_mcp::models::{
        build_server_capabilities, CapabilityScope, ToolGroupEntry, ToolGroupRecord,
        LATEST_MCP_PROTOCOL_VERSION,
    };
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    // 1. Capabilities flip resources.subscribe = true while keeping resources.listChanged = false for 2026-07-28
    let ctx = Arc::new(make_ctx("phase2-p1-6-secret"));
    let caps_2026 = build_server_capabilities(
        &ctx.config,
        CapabilityScope::Global,
        LATEST_MCP_PROTOCOL_VERSION,
    );
    assert_eq!(caps_2026["resources"]["subscribe"].as_bool(), Some(true));
    assert_eq!(caps_2026["resources"]["listChanged"].as_bool(), Some(false));

    // Create a test tool group containing `accounting`
    let grp = ToolGroupRecord::new(
        "sse-grp",
        "SSE Group",
        "Group for SSE subscription tests",
        vec![ToolGroupEntry {
            server_name: "accounting".to_string(),
            tool_name: None,
        }],
    );
    ctx.registry.save_tool_group(grp);

    // 2. Verify resources/subscribe, resources/unsubscribe, and non-SSE subscriptions/listen across ALL 3 MCP surfaces
    for route in ["/omni/mcp", "/accounting/mcp", "/groups/sse-grp/mcp"] {
        let sub_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "resources/subscribe",
            "params": { "uri": "skill://sub-test/SKILL.md" }
        })
        .to_string_compact()
        .into_bytes();
        let (st, ct, _, body) = ctx.handle_http("POST", route, &HashMap::new(), &sub_body);
        assert_eq!(st, 200, "resources/subscribe failed on {route}");
        assert!(ct.contains("application/json"));
        let parsed = JsonValue::parse(&String::from_utf8_lossy(&body)).unwrap();
        assert_eq!(parsed["result"]["subscribed"].as_bool(), Some(true));

        // Non-SSE POST subscriptions/listen preserves JSON ack contract
        let listen_body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "subscriptions/listen",
            "params": {}
        })
        .to_string_compact()
        .into_bytes();
        let (lst, lct, _, lbody) = ctx.handle_http("POST", route, &HashMap::new(), &listen_body);
        assert_eq!(lst, 200, "non-SSE subscriptions/listen failed on {route}");
        assert!(lct.contains("application/json"));
        let lparsed = JsonValue::parse(&String::from_utf8_lossy(&lbody)).unwrap();
        assert_eq!(lparsed["result"]["status"].as_str(), Some("ok"));

        let unsub_body = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/unsubscribe",
            "params": { "uri": "skill://sub-test/SKILL.md" }
        })
        .to_string_compact()
        .into_bytes();
        let (ust, _, _, ubody) = ctx.handle_http("POST", route, &HashMap::new(), &unsub_body);
        assert_eq!(ust, 200, "resources/unsubscribe failed on {route}");
        let uparsed = JsonValue::parse(&String::from_utf8_lossy(&ubody)).unwrap();
        assert_eq!(uparsed["result"]["unsubscribed"].as_bool(), Some(true));
    }

    // 3. Preserve GET /omni/mcp and GET /groups/<slug>/mcp 405 on SSE-only Accept
    let mut sse_only_hdrs = HashMap::new();
    sse_only_hdrs.insert("accept".to_string(), "text/event-stream".to_string());
    for route in ["/omni/mcp", "/groups/sse-grp/mcp"] {
        let (st, _, hdrs, _) = ctx.handle_http("GET", route, &sse_only_hdrs, b"");
        assert_eq!(st, 405, "SSE-only GET {route} must remain 405");
        assert!(hdrs
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("allow") && v == "POST, DELETE"));
    }

    // 4. Verify OMNI_REQUIRE_MCP_AUTH still blocks unauthenticated SSE subscriptions/listen with 401
    {
        let mut auth_cfg = OmniConfig::from_env();
        auth_cfg.data_dir = unique_test_data_dir();
        auth_cfg.demo_seed = true;
        auth_cfg.require_mcp_auth = true;
        let auth_ctx = ProductionGatewayContext::new(Some(auth_cfg));
        let listen_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "subscriptions/listen",
            "params": {}
        })
        .to_string_compact()
        .into_bytes();
        let (st, _, _, _) = auth_ctx.handle_http("POST", "/omni/mcp", &sse_only_hdrs, &listen_body);
        assert_eq!(
            st, 401,
            "unauthenticated SSE subscriptions/listen must return 401"
        );
    }

    // 5. Live async SSE push streaming on /omni/mcp, /accounting/mcp, and /groups/sse-grp/mcp
    let (addr, shutdown_tx, server_handle) = spawn_test_async_gateway(ctx.clone()).await;

    let global_session = HttpUpstreamSession::new(
        "sse-global",
        format!("http://{}/omni/mcp", addr),
        None,
        BTreeMap::new(),
        SessionMode::Stateless,
        PathBuf::new(),
        5_000,
        true,
    )
    .with_stateless_auth(true);

    let mut global_stream = global_session
        .open_subscription_stream_async(None)
        .await
        .expect("open global SSE subscriptions/listen stream");

    // Verify internal marker header is stripped before wire write
    assert!(
        !global_stream
            .headers()
            .keys()
            .any(|k| k.eq_ignore_ascii_case("x-omni-internal-mcp-sse-scope")),
        "internal scope marker header must never leak on the wire"
    );

    // Subscribe to a specific resource URI on global scope
    ctx.subscriptions
        .subscribe("global", "config://live-target.json");

    // Trigger a real mutation via REST API: toggle tool status on `accounting` -> emits `tool.updated`
    let mut admin_hdrs = HashMap::new();
    admin_hdrs.insert(
        "authorization".to_string(),
        "Bearer phase2-p1-6-secret".to_string(),
    );
    let toggle_body = json!({
        "serverName": "accounting",
        "toolName": "refund",
        "status": "DISABLED"
    })
    .to_string_compact()
    .into_bytes();
    let (t_st, _, _, _) = ctx.handle_http(
        "POST",
        "/api/tools/toggle_status",
        &admin_hdrs,
        &toggle_body,
    );
    assert_eq!(t_st, 200);

    let ev1 = tokio::time::timeout(Duration::from_secs(2), global_stream.next_event())
        .await
        .expect("receive tool.updated SSE within 2s")
        .expect("SSE decode ok")
        .expect("SSE frame present");
    assert_eq!(ev1.event.as_deref(), Some("message"));
    let ev1_id = ev1.id.clone().expect("SSE event id present");
    let ev1_json = JsonValue::parse(&ev1.data).unwrap();
    assert_eq!(
        ev1_json["method"].as_str(),
        Some("notifications/tools/list_changed")
    );

    // Emit resource.updated for subscribed URI -> receives notifications/resources/updated
    ctx.event_bus.publish(
        "resource.updated",
        json!({ "uri": "config://live-target.json" }),
    );
    let ev2 = tokio::time::timeout(Duration::from_secs(2), global_stream.next_event())
        .await
        .expect("receive resource.updated SSE within 2s")
        .expect("SSE decode ok")
        .expect("SSE frame present");
    let ev2_json = JsonValue::parse(&ev2.data).unwrap();
    assert_eq!(
        ev2_json["method"].as_str(),
        Some("notifications/resources/updated")
    );
    assert_eq!(
        ev2_json["params"]["uri"].as_str(),
        Some("config://live-target.json")
    );
    let replay_cursor = ev2.id.clone().expect("ev2 id");

    // Drop stream, publish another mutation (save skill via REST API), reconnect with Last-Event-ID!
    drop(global_stream);
    let skill_body = json!({
        "slug": "sse-replay-skill",
        "name": "SSE Replay Skill",
        "description": "Triggers skills.saved for Last-Event-ID replay",
        "files": [
            {
                "path": "SKILL.md",
                "mime_type": "text/markdown",
                "content": "---\nname: SSE Replay Skill\ndescription: Replay test\n---\n# Replay\n"
            }
        ]
    })
    .to_string_compact()
    .into_bytes();
    let (sk_st, _, _, _) = ctx.handle_http("POST", "/api/v1/skills", &admin_hdrs, &skill_body);
    assert_eq!(sk_st, 200);

    let mut replayed_stream = global_session
        .open_subscription_stream_async(Some(&replay_cursor))
        .await
        .expect("reopen SSE stream with Last-Event-ID");
    let replayed = tokio::time::timeout(Duration::from_secs(2), replayed_stream.next_event())
        .await
        .expect("receive replayed skills.saved notification")
        .expect("replayed SSE ok")
        .expect("replayed frame present");
    let replayed_json = JsonValue::parse(&replayed.data).unwrap();
    assert_eq!(
        replayed_json["method"].as_str(),
        Some("notifications/resources/list_changed")
    );
    assert_ne!(
        replayed.id.as_deref(),
        Some(ev1_id.as_str()),
        "replayed event id must advance past earlier events"
    );
    drop(replayed_stream);

    // 6. Verify live SSE push on /accounting/mcp (service scope) and /groups/sse-grp/mcp (group scope)
    let svc_session = HttpUpstreamSession::new(
        "sse-accounting",
        format!("http://{}/accounting/mcp", addr),
        None,
        BTreeMap::new(),
        SessionMode::Stateless,
        PathBuf::new(),
        5_000,
        true,
    )
    .with_stateless_auth(true);
    let grp_session = HttpUpstreamSession::new(
        "sse-grp",
        format!("http://{}/groups/sse-grp/mcp", addr),
        None,
        BTreeMap::new(),
        SessionMode::Stateless,
        PathBuf::new(),
        5_000,
        true,
    )
    .with_stateless_auth(true);

    let mut svc_stream = svc_session
        .open_subscription_stream_async(None)
        .await
        .expect("open service SSE stream");
    let mut grp_stream = grp_session
        .open_subscription_stream_async(None)
        .await
        .expect("open group SSE stream");

    // Re-enable accounting/refund via REST API -> both /accounting/mcp and /groups/sse-grp/mcp receive push!
    let enable_body = json!({
        "serverName": "accounting",
        "toolName": "refund",
        "status": "ENABLED"
    })
    .to_string_compact()
    .into_bytes();
    let (en_st, _, _, _) = ctx.handle_http(
        "POST",
        "/api/tools/toggle_status",
        &admin_hdrs,
        &enable_body,
    );
    assert_eq!(en_st, 200);

    let svc_ev = tokio::time::timeout(Duration::from_secs(2), svc_stream.next_event())
        .await
        .expect("service SSE wakeup")
        .unwrap()
        .unwrap();
    assert_eq!(
        JsonValue::parse(&svc_ev.data).unwrap()["method"].as_str(),
        Some("notifications/tools/list_changed")
    );

    let grp_ev = tokio::time::timeout(Duration::from_secs(2), grp_stream.next_event())
        .await
        .expect("group SSE wakeup")
        .unwrap()
        .unwrap();
    assert_eq!(
        JsonValue::parse(&grp_ev.data).unwrap()["method"].as_str(),
        Some("notifications/tools/list_changed")
    );

    // 7. Clean shutdown exits listener and closes active SSE streams promptly
    let _ = shutdown_tx.send(true);
    let svc_eof = tokio::time::timeout(Duration::from_secs(2), svc_stream.next_event())
        .await
        .expect("SSE stream exits promptly on shutdown")
        .expect("clean EOF");
    assert!(svc_eof.is_none(), "expected clean EOF after shutdown");
    drop(grp_stream);
    tokio::time::timeout(Duration::from_secs(2), server_handle)
        .await
        .expect("listener task exited cleanly")
        .expect("listener join ok");
}

#[cfg(feature = "vfs")]
#[tokio::test]
async fn p0_4_vfs_reload_inode_stability_debounced_event_bus_and_remote_sse_watcher() {
    use omni_mcp::extension::vfs_bridge::{
        global_vfs_metrics, spawn_event_bus_invalidator, spawn_remote_catalog_watcher,
        OmniGatewayVfsBackend, RemoteMcpVfsBackend, VfsMutationPolicy, VfsScope,
    };
    use omni_vfs::backend::{
        BoxFuture, CatalogSnapshot, ResourcePayload, SkillEntry, ToolCallRequest, VfsBackend,
    };
    use omni_vfs::json::JsonValue as VfsJsonValue;
    use omni_vfs::{FsError, ToolOutput, ToolStatus, Vfs, ROOT};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    // 1. Custom mutable backend to test Vfs::reload() inode stability, hard-links & monotonic allocation
    struct MutableCatalogBackend {
        snapshot: Mutex<CatalogSnapshot>,
    }

    impl VfsBackend for MutableCatalogBackend {
        fn server_name(&self) -> &str {
            "mutable-test"
        }

        fn discover_catalog(&self) -> BoxFuture<'_, Result<CatalogSnapshot, String>> {
            let snap = self.snapshot.lock().unwrap().clone();
            Box::pin(async move { Ok(snap) })
        }

        fn read_resource<'a>(
            &'a self,
            uri: &'a str,
        ) -> BoxFuture<'a, Result<ResourcePayload, String>> {
            let content = format!("body:{uri}").into_bytes();
            Box::pin(async move {
                Ok(ResourcePayload {
                    bytes: content,
                    mime: Some("text/markdown".to_string()),
                    ttl: Some(Duration::from_secs(30)),
                })
            })
        }

        fn call_tool(&self, _req: ToolCallRequest) -> BoxFuture<'_, Result<ToolOutput, String>> {
            Box::pin(async move {
                Ok(ToolOutput {
                    bytes: b"{\"ok\":true}".to_vec(),
                    status: ToolStatus::Json,
                })
            })
        }
    }

    let make_tool = |name: &str| {
        VfsJsonValue::parse(&format!(
            r#"{{"name":"{name}","description":"tool {name}","inputSchema":{{"type":"object","properties":{{}}}}}}"#
        ))
        .unwrap()
    };
    let make_skill = |slug: &str| {
        SkillEntry {
        uri: format!("skill://{slug}/SKILL.md"),
        frontmatter: Some(
            VfsJsonValue::parse(&format!(r#"{{"name":"{slug}","description":"desc {slug}"}}"#))
                .unwrap(),
        ),
        resources: vec![VfsJsonValue::parse(&format!(
            r#"{{"uri":"skill://{slug}/SKILL.md","name":"SKILL.md","mimeType":"text/markdown","size":10}}"#
        ))
        .unwrap()],
    }
    };

    let backend = Arc::new(MutableCatalogBackend {
        snapshot: Mutex::new(CatalogSnapshot {
            tools: vec![make_tool("echo"), make_tool("z_tool")],
            resources: Vec::new(),
            skills: vec![make_skill("skill-a")],
        }),
    });

    let vfs = Vfs::mount(
        vec![backend.clone()],
        Path::new("/usr/bin/omni-fs-helper"),
        None,
    )
    .await
    .expect("initial mount");
    assert_eq!(vfs.generation(), 1);

    let ino_tools_dir = vfs.resolve_path("tools").unwrap();
    let ino_echo = vfs.resolve_path("tools/echo").unwrap();
    let ino_z_tool = vfs.resolve_path("tools/z_tool").unwrap();
    let ino_skill_a = vfs.resolve_path("skills/skill-a/SKILL.md").unwrap();
    let ino_res_skill_a = vfs
        .resolve_path("resources/skill/skill-a/SKILL.md")
        .unwrap();
    let ino_search = vfs.resolve_path("search").unwrap();
    assert_eq!(
        ino_skill_a, ino_res_skill_a,
        "skill alias and resource must share hard-link inode"
    );

    // Keep an open handle on `tools/echo` across reload
    let opened_echo = vfs.open(ino_echo).await.expect("open echo before reload");

    // Mutate catalog: insert `alpha` BEFORE `echo`, remove `z_tool`, add `skill-b`
    {
        let mut snap = backend.snapshot.lock().unwrap();
        snap.tools = vec![make_tool("alpha"), make_tool("echo")];
        snap.skills = vec![make_skill("skill-a"), make_skill("skill-b")];
    }

    let gen2 = vfs.reload().await.expect("reload #1");
    assert_eq!(gen2, 2);
    assert_eq!(vfs.generation(), 2);

    // Unchanged (path, kind) nodes MUST retain exact original inode numbers
    assert_eq!(vfs.resolve_path("/").unwrap(), ROOT);
    assert_eq!(vfs.resolve_path("tools").unwrap(), ino_tools_dir);
    assert_eq!(
        vfs.resolve_path("tools/echo").unwrap(),
        ino_echo,
        "tools/echo inode must remain stable even when tools/alpha is inserted before it"
    );
    assert_eq!(
        vfs.resolve_path("skills/skill-a/SKILL.md").unwrap(),
        ino_skill_a
    );
    assert_eq!(
        vfs.resolve_path("resources/skill/skill-a/SKILL.md")
            .unwrap(),
        ino_skill_a,
        "hard-link inode must stay identical across reload"
    );
    assert_eq!(vfs.resolve_path("search").unwrap(), ino_search);

    // Removed node returns NotFound
    assert_eq!(vfs.resolve_path("tools/z_tool"), Err(FsError::NotFound));

    // Newly added nodes receive strictly monotonic inodes > previous max
    let ino_alpha = vfs.resolve_path("tools/alpha").unwrap();
    let ino_skill_b = vfs.resolve_path("skills/skill-b/SKILL.md").unwrap();
    assert!(ino_alpha > ino_z_tool && ino_alpha > ino_search);
    assert!(ino_skill_b > ino_z_tool && ino_skill_b != ino_alpha);

    // Open handle created before reload remains readable
    let chunk = vfs
        .read(ino_echo, opened_echo.fh, 0, 64)
        .expect("read pre-reload handle");
    assert!(!chunk.as_ref().is_empty());
    vfs.release(ino_echo, opened_echo.fh);

    // Third reload replacing `alpha` with `beta` must NOT reuse `alpha`'s inode
    {
        let mut snap = backend.snapshot.lock().unwrap();
        snap.tools = vec![make_tool("beta"), make_tool("echo")];
    }
    let gen3 = vfs.reload().await.expect("reload #2");
    assert_eq!(gen3, 3);
    assert_eq!(vfs.resolve_path("tools/echo").unwrap(), ino_echo);
    let ino_beta = vfs.resolve_path("tools/beta").unwrap();
    assert!(
        ino_beta > ino_alpha && ino_beta > ino_skill_b,
        "new inode {} must be strictly monotonic above previous inodes ({}, {})",
        ino_beta,
        ino_alpha,
        ino_skill_b
    );

    // 2. End-to-end debounced `spawn_event_bus_invalidator(ctx, vfs, true)` + `/metrics` counter
    let ctx = Arc::new(make_ctx("phase2-p0-4-secret"));
    let gw_backend = Arc::new(OmniGatewayVfsBackend::new(
        ctx.clone(),
        VfsScope::Fleet,
        VfsMutationPolicy::Deny,
        "watch-test",
    ));
    let gw_vfs = Vfs::mount(vec![gw_backend], Path::new("/usr/bin/omni-fs-helper"), None)
        .await
        .expect("mount gateway vfs");
    let before_reloads = global_vfs_metrics()
        .catalog_reloads_total
        .load(Ordering::Relaxed);
    let invalidator = spawn_event_bus_invalidator(ctx.clone(), gw_vfs.clone(), true);
    // Let spawned task subscribe to EventBus
    tokio::time::sleep(Duration::from_millis(30)).await;

    let mut admin_hdrs = HashMap::new();
    admin_hdrs.insert(
        "authorization".to_string(),
        "Bearer phase2-p0-4-secret".to_string(),
    );
    // Burst of 5 catalog mutation events within <10ms should coalesce via 100ms debounce
    let new_skill_body = json!({
        "slug": "watch-live-skill",
        "name": "Watch Live Skill",
        "description": "Dynamically added while VFS mounted",
        "files": [
            {
                "path": "SKILL.md",
                "mime_type": "text/markdown",
                "content": "---\nname: Watch Live Skill\ndescription: Live reload test\n---\n# Live Reloaded\n"
            }
        ]
    })
    .to_string_compact()
    .into_bytes();
    let (sk_st, _, _, _) = ctx.handle_http("POST", "/api/v1/skills", &admin_hdrs, &new_skill_body);
    assert_eq!(sk_st, 200);
    ctx.event_bus
        .publish("tool.updated", json!({ "server_name": "accounting" }));
    ctx.event_bus
        .publish("server.updated", json!({ "server_name": "accounting" }));
    ctx.event_bus
        .publish("group.updated", json!({ "slug": "ops" }));
    ctx.event_bus
        .publish("registry.reloaded", json!({ "source": "burst-test" }));

    // Wait for debounce + reload
    tokio::time::sleep(Duration::from_millis(350)).await;
    let skill_bytes = gw_vfs
        .read_path("skills/watch-live-skill/SKILL.md")
        .await
        .expect("newly published skill must appear via debounced watch_catalog reload");
    assert!(String::from_utf8_lossy(&skill_bytes).contains("# Live Reloaded"));
    assert!(
        gw_vfs.generation() >= 2 && gw_vfs.generation() <= 3,
        "burst of 5 events should coalesce cleanly via debounce, got generation {}",
        gw_vfs.generation()
    );
    let after_reloads = global_vfs_metrics()
        .catalog_reloads_total
        .load(Ordering::Relaxed);
    assert!(after_reloads > before_reloads);
    invalidator.abort();

    // Verify /metrics exposes omni_vfs_catalog_reloads_total
    let (m_st, _, _, m_body) = ctx.handle_http("GET", "/metrics", &HashMap::new(), b"");
    assert_eq!(m_st, 200);
    let m_text = String::from_utf8_lossy(&m_body);
    assert!(
        m_text.contains("omni_vfs_catalog_reloads_total"),
        "expected omni_vfs_catalog_reloads_total in /metrics"
    );

    // 3. End-to-end `spawn_remote_catalog_watcher` driven by live P1-6 SSE push (long 60s poll interval)
    let (addr, shutdown_tx, server_handle) = spawn_test_async_gateway(ctx.clone()).await;
    let remote_session = HttpUpstreamSession::new(
        "remote-watch-gw",
        format!("http://{}/omni/mcp", addr),
        None,
        BTreeMap::new(),
        SessionMode::Stateful,
        PathBuf::new(),
        5_000,
        true,
    )
    .with_stateless_auth(true);
    let remote_backend = Arc::new(RemoteMcpVfsBackend::from_http(
        "remote-watch-gw",
        remote_session,
        VfsMutationPolicy::Deny,
        4,
    ));
    let remote_http = remote_backend.http_session().expect("http session");
    let remote_vfs = Vfs::mount(
        vec![remote_backend],
        Path::new("/usr/bin/omni-fs-helper"),
        None,
    )
    .await
    .expect("mount remote vfs");
    assert_eq!(
        remote_vfs.resolve_path("skills/remote-sse-watched/SKILL.md"),
        Err(FsError::NotFound)
    );

    // Use a 60s polling fallback interval so only real P1-6 SSE push can trigger reload within 1.5s!
    let watcher =
        spawn_remote_catalog_watcher(remote_http, remote_vfs.clone(), Duration::from_secs(60));
    tokio::time::sleep(Duration::from_millis(120)).await;

    let remote_skill_body = json!({
        "slug": "remote-sse-watched",
        "name": "Remote SSE Watched",
        "description": "Pushed over live subscriptions/listen SSE",
        "files": [
            {
                "path": "SKILL.md",
                "mime_type": "text/markdown",
                "content": "---\nname: Remote SSE Watched\ndescription: SSE push reload\n---\n# Remote SSE OK\n"
            }
        ]
    })
    .to_string_compact()
    .into_bytes();
    let (rsk_st, _, _, _) =
        ctx.handle_http("POST", "/api/v1/skills", &admin_hdrs, &remote_skill_body);
    assert_eq!(rsk_st, 200);

    let mut found = false;
    for _ in 0..30 {
        if remote_vfs
            .resolve_path("skills/remote-sse-watched/SKILL.md")
            .is_ok()
        {
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        found,
        "spawn_remote_catalog_watcher must reload remote VFS via live P1-6 SSE push well before 60s poll interval"
    );
    let remote_bytes = remote_vfs
        .read_path("skills/remote-sse-watched/SKILL.md")
        .await
        .expect("read reloaded remote skill");
    assert!(String::from_utf8_lossy(&remote_bytes).contains("# Remote SSE OK"));

    watcher.abort();
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_handle).await;

    // 4. Verify SHA-256-deduped polling fallback when remote server does NOT support SSE subscriptions/listen
    let poll_tool_list = Arc::new(Mutex::new(vec!["poll_tool_a".to_string()]));
    let poll_tool_list_srv = poll_tool_list.clone();
    let poll_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let poll_addr = poll_listener.local_addr().unwrap();
    let poll_server = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut sock, _)) = poll_listener.accept().await {
            let tools_ref = poll_tool_list_srv.clone();
            tokio::spawn(async move {
                let mut req_bytes = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut hdr_end = None;
                let mut expected_len = 0usize;
                loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req_bytes.extend_from_slice(&tmp[..n]);
                    if hdr_end.is_none() {
                        if let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            let h = String::from_utf8_lossy(&req_bytes[..pos]);
                            for line in h.lines() {
                                if let Some(v) = line.split_once(':').and_then(|(k, v)| {
                                    k.eq_ignore_ascii_case("content-length").then_some(v)
                                }) {
                                    expected_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                            hdr_end = Some(pos + 4);
                        }
                    }
                    if let Some(start) = hdr_end {
                        if req_bytes.len() >= start + expected_len {
                            break;
                        }
                    }
                }
                if req_bytes.is_empty() {
                    return;
                }
                let text = String::from_utf8_lossy(&req_bytes);
                let body_start = hdr_end.unwrap_or(text.len());
                let body_str = &text[body_start..];
                let req = JsonValue::parse(body_str).unwrap_or_else(|_| JsonValue::object());
                let id = req.get("id").cloned().unwrap_or(JsonValue::Int(1));
                let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                let resp_json = match method {
                    "initialize" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "protocolVersion": "2025-11-25", "capabilities": {} }
                    }),
                    "notifications/initialized" => {
                        let _ = sock
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        let _ = sock.flush().await;
                        let _ = sock.shutdown().await;
                        return;
                    }
                    "subscriptions/listen" => {
                        // Return JSON (NOT text/event-stream) so watcher falls back to SHA-256 polling
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "status": "ok" }
                        })
                    }
                    "tools/list" => {
                        let tools: Vec<JsonValue> = tools_ref
                            .lock()
                            .unwrap()
                            .iter()
                            .map(|name| {
                                json!({
                                    "name": name.clone(),
                                    "description": format!("tool {name}"),
                                    "inputSchema": { "type": "object", "properties": {} }
                                })
                            })
                            .collect();
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "tools": JsonValue::Array(tools) }
                        })
                    }
                    "resources/list" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "resources": [] }
                    }),
                    "skills/list" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "skills": [] }
                    }),
                    _ => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": "Method not found" }
                    }),
                };
                let resp_bytes = resp_json.to_string_compact().into_bytes();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_bytes.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&resp_bytes).await;
                let _ = sock.flush().await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let poll_session = HttpUpstreamSession::new(
        "poll-fallback-gw",
        format!("http://{}/mcp", poll_addr),
        None,
        BTreeMap::new(),
        SessionMode::Stateless,
        PathBuf::new(),
        3_000,
        true,
    )
    .with_stateless_auth(true);
    let poll_backend = Arc::new(RemoteMcpVfsBackend::from_http(
        "poll-fallback-gw",
        poll_session,
        VfsMutationPolicy::Deny,
        4,
    ));
    let poll_http = poll_backend.http_session().expect("poll http session");
    let poll_vfs = Vfs::mount(
        vec![poll_backend],
        Path::new("/usr/bin/omni-fs-helper"),
        None,
    )
    .await
    .expect("mount poll fallback vfs");
    assert_eq!(poll_vfs.generation(), 1);
    let ino_poll_a = poll_vfs.resolve_path("tools/poll_tool_a").unwrap();

    let poll_watcher =
        spawn_remote_catalog_watcher(poll_http, poll_vfs.clone(), Duration::from_millis(120));

    // Unchanged polls must NOT trigger redundant Vfs::reload() (SHA-256 dedup)
    tokio::time::sleep(Duration::from_millis(320)).await;
    assert_eq!(
        poll_vfs.generation(),
        1,
        "unchanged polling ticks must be SHA-256 deduplicated with zero reloads"
    );

    // Mutate catalog -> next poll detects SHA-256 change, reloads, preserves poll_tool_a inode
    poll_tool_list
        .lock()
        .unwrap()
        .push("poll_tool_b".to_string());
    let mut poll_found = false;
    for _ in 0..25 {
        if poll_vfs.resolve_path("tools/poll_tool_b").is_ok() {
            poll_found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        poll_found,
        "SHA-256 polling fallback must detect added tool and reload VFS"
    );
    assert_eq!(poll_vfs.generation(), 2);
    assert_eq!(
        poll_vfs.resolve_path("tools/poll_tool_a").unwrap(),
        ino_poll_a
    );

    poll_watcher.abort();
    poll_server.abort();
}

#[cfg(all(feature = "async-runtime", feature = "tls-rustls"))]
fn generate_phase2_test_ed25519_cert() -> (String, String, Vec<u8>) {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else if body.len() < 256 {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.push((body.len() >> 8) as u8);
            out.push((body.len() & 0xff) as u8);
        }
        out.extend_from_slice(body);
        out
    }
    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(bytes.len() + 1);
        body.push(0x00);
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }
    fn pem(label: &str, der: &[u8]) -> String {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            encode_base64_standard(der)
        )
    }
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let alg_id = der_tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
    let cn_attr = der_tlv(
        0x30,
        &[
            &[0x06, 0x03, 0x55, 0x04, 0x03][..],
            &der_tlv(0x0c, b"localhost"),
        ]
        .concat(),
    );
    let name = der_tlv(0x30, &der_tlv(0x31, &cn_attr));
    let validity = der_tlv(
        0x30,
        &[
            der_tlv(0x17, b"200101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ]
        .concat(),
    );
    let spki = der_tlv(
        0x30,
        &[alg_id.clone(), der_bit_string(kp.public_key().as_ref())].concat(),
    );
    let san_seq = der_tlv(0x30, &der_tlv(0x82, b"localhost"));
    let san_ext = der_tlv(
        0x30,
        &[
            &[0x06, 0x03, 0x55, 0x1d, 0x11][..],
            &der_tlv(0x04, &san_seq),
        ]
        .concat(),
    );
    let exts = der_tlv(0xa3, &der_tlv(0x30, &san_ext));
    let tbs = der_tlv(
        0x30,
        &[
            der_tlv(0xa0, &der_tlv(0x02, &[0x02])),
            der_tlv(0x02, &[0x01]),
            alg_id.clone(),
            name.clone(),
            validity,
            name,
            spki,
            exts,
        ]
        .concat(),
    );
    let sig = kp.sign(&tbs);
    let cert_der = der_tlv(0x30, &[tbs, alg_id, der_bit_string(sig.as_ref())].concat());
    (
        pem("CERTIFICATE", &cert_der),
        pem("PRIVATE KEY", pkcs8.as_ref()),
        cert_der,
    )
}

#[cfg(all(feature = "async-runtime", feature = "tls-rustls"))]
#[tokio::test]
async fn p1_7_live_async_client_tls_stream_handshake_large_payload_and_https_gateway() {
    use omni_mcp::server::listener::AsyncTlsStream;
    use omni_mcp::server::{build_inbound_tls_config_from_pem, AsyncClientTlsStream};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (cert_pem, key_pem, cert_der) = generate_phase2_test_ed25519_cert();
    let server_tls =
        build_inbound_tls_config_from_pem(&cert_pem, &key_pem, None).expect("build ServerConfig");

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(cert_der))
        .expect("add self-signed cert");
    let client_tls = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    // 1. Direct loopback AsyncTlsStream::accept <-> AsyncClientTlsStream::connect with >128 KiB payload
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_cfg = server_tls.clone();
    let echo_srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = AsyncTlsStream::accept(tcp, srv_cfg)
            .await
            .expect("server TLS accept");
        let mut buf = Vec::new();
        tls.read_to_end(&mut buf).await.expect("server read_to_end");
        tls.write_all(&buf).await.expect("server write_all");
        tls.flush().await.expect("server flush");
        tls.shutdown().await.expect("server shutdown");
        buf.len()
    });

    let client_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let sni = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    let mut client_stream = AsyncClientTlsStream::connect(client_tcp, client_tls.clone(), sni)
        .await
        .expect("client TLS connect");

    let payload: Vec<u8> = (0..(160 * 1024)).map(|i| ((i * 31) % 251) as u8).collect();
    client_stream.write_all(&payload).await.unwrap();
    client_stream.flush().await.unwrap();
    client_stream.shutdown().await.unwrap();

    let mut echoed = Vec::new();
    client_stream.read_to_end(&mut echoed).await.unwrap();
    let srv_len = tokio::time::timeout(Duration::from_secs(5), echo_srv)
        .await
        .expect("echo server finished")
        .unwrap();
    assert_eq!(srv_len, payload.len());
    assert_eq!(
        echoed, payload,
        "large TLS bidirectional payload must match byte-for-byte"
    );

    // 2. Live HTTPS request over AsyncClientTlsStream::connect against real async gateway listener
    let ctx = Arc::new(make_ctx("phase2-https-tls-secret"));
    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let gw_handle = tokio::spawn(async move {
        omni_mcp::server::serve_async_listener(gw_listener, ctx, Some(server_tls), shutdown_rx)
            .await;
    });

    let tcp = tokio::net::TcpStream::connect(gw_addr).await.unwrap();
    let sni = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    let mut https = AsyncClientTlsStream::connect(tcp, client_tls, sni)
        .await
        .expect("connect to HTTPS gateway");
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"#;
    let req = format!(
        "POST /omni/mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    https.write_all(req.as_bytes()).await.unwrap();
    https.flush().await.unwrap();
    let mut raw_resp = Vec::new();
    https.read_to_end(&mut raw_resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&raw_resp);
    assert!(
        resp_str.starts_with("HTTP/1.1 200 OK"),
        "expected HTTPS 200 OK, got: {resp_str}"
    );
    assert!(
        resp_str.contains("\"result\":{\"resultType\":\"complete\"}"),
        "expected JSON-RPC ping result over HTTPS, got: {resp_str}"
    );

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), gw_handle).await;
}

#[cfg(feature = "async-runtime")]
#[tokio::test]
async fn p1_7_chunked_sse_utf8_keepalive_and_stateful_404_reinit_on_subscriptions_listen() {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let listen_attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = listen_attempts.clone();

    let server = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut req_bytes = Vec::new();
            let mut req_buf = [0u8; 4096];
            let mut hdr_end = None;
            let mut expected_len = 0usize;
            loop {
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                req_bytes.extend_from_slice(&req_buf[..n]);
                if hdr_end.is_none() {
                    if let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let h = String::from_utf8_lossy(&req_bytes[..pos]);
                        for line in h.lines() {
                            if let Some(v) = line.split_once(':').and_then(|(k, v)| {
                                k.eq_ignore_ascii_case("content-length").then_some(v)
                            }) {
                                expected_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                        hdr_end = Some(pos + 4);
                    }
                }
                if let Some(start) = hdr_end {
                    if req_bytes.len() >= start + expected_len {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&req_bytes);
            if req.contains("\"initialize\"") {
                let body = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","capabilities":{"resources":{"subscribe":true}}}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sid-live\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
                let _ = sock.shutdown().await;
            } else if req.contains("notifications/initialized") {
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = sock.flush().await;
                let _ = sock.shutdown().await;
            } else if req.contains("subscriptions/listen") {
                assert!(
                    req.contains("Mcp-Session-Id: sid-live"),
                    "stateful open_subscription_stream_async must initialize and send Mcp-Session-Id, got: {req}"
                );
                let attempt = attempts_srv.fetch_add(1, Ordering::SeqCst);
                if attempt == 0 {
                    // Simulate expired session -> HTTP 404; client must re-init and retry!
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 15\r\nConnection: close\r\n\r\nsession expired",
                        )
                        .await;
                    let _ = sock.flush().await;
                    let _ = sock.shutdown().await;
                    continue;
                }
                // Serve Transfer-Encoding: chunked SSE with a keepalive comment and multi-byte UTF-8
                // payload split right across chunk boundaries.
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(hdr.as_bytes()).await;

                let sse_payload = ": keepalive\n\nid: 42\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/resources/updated\",\"params\":{\"uri\":\"doc://\u{1F680}\u{65E5}\u{672C}\u{8A9E}\"}}\n\n";
                let bytes = sse_payload.as_bytes();
                // Split right in the middle of the 4-byte emoji UTF-8 sequence!
                let split_idx = bytes
                    .windows(4)
                    .position(|w| w == "\u{1F680}".as_bytes())
                    .unwrap()
                    + 2;
                let c1 = &bytes[..split_idx];
                let c2 = &bytes[split_idx..];
                let _ = sock
                    .write_all(format!("{:x}\r\n", c1.len()).as_bytes())
                    .await;
                let _ = sock.write_all(c1).await;
                let _ = sock.write_all(b"\r\n").await;
                let _ = sock
                    .write_all(format!("{:x}\r\n", c2.len()).as_bytes())
                    .await;
                let _ = sock.write_all(c2).await;
                let _ = sock.write_all(b"\r\n0\r\n\r\n").await;
                let _ = sock.flush().await;
                let _ = sock.shutdown().await;
                break;
            }
        }
    });

    let session = HttpUpstreamSession::new(
        "chunked-sse-stateful",
        format!("http://{}/mcp", addr),
        None,
        BTreeMap::new(),
        SessionMode::Stateful,
        PathBuf::new(),
        3_000,
        true,
    )
    .with_stateless_auth(true);

    // Call open_subscription_stream_async directly without calling initialize_async() first!
    let mut stream = session
        .open_subscription_stream_async(None)
        .await
        .expect("stateful auto-init + 404 reinit + chunked SSE open");
    assert_eq!(listen_attempts.load(Ordering::SeqCst), 2);

    let frame = tokio::time::timeout(Duration::from_secs(2), stream.next_event())
        .await
        .expect("chunked SSE frame")
        .expect("decode ok")
        .expect("frame present");
    assert_eq!(frame.id.as_deref(), Some("42"));
    let parsed = JsonValue::parse(&frame.data).expect("valid JSON after chunked UTF-8 reassembly");
    assert_eq!(
        parsed["params"]["uri"].as_str(),
        Some("doc://\u{1F680}\u{65E5}\u{672C}\u{8A9E}"),
        "multi-byte UTF-8 across chunk boundary must not be corrupted"
    );
    let eof = stream.next_event().await.expect("clean chunked EOF");
    assert!(eof.is_none());
    let _ = server.await;
}

#[cfg(feature = "async-runtime")]
#[tokio::test]
async fn p1_6_scope_isolation_post_restart_last_event_id_event_bus_ordering_and_sync_sse() {
    use omni_mcp::models::{ToolGroupEntry, ToolGroupRecord};
    use std::io::{BufRead, BufReader, Write};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    let ctx = Arc::new(make_ctx("phase2-p1-6-sec-secret"));
    let grp = ToolGroupRecord::new(
        "only-accounting",
        "Only Accounting",
        "Scoped group",
        vec![ToolGroupEntry {
            server_name: "accounting".to_string(),
            tool_name: None,
        }],
    );
    ctx.registry.save_tool_group(grp);

    // 1. Cross-scope subscription isolation on /groups/<slug>/mcp and /<service>/mcp (SSE + non-SSE)
    let mut sse_hdrs = HashMap::new();
    sse_hdrs.insert("accept".to_string(), "text/event-stream".to_string());
    let forbidden_listen = json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "subscriptions/listen",
        "params": { "uri": "ext://other-secret-srv/vault" }
    })
    .to_string_compact()
    .into_bytes();
    let forbidden_sub = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "resources/subscribe",
        "params": { "uri": "ext://other-secret-srv/vault" }
    })
    .to_string_compact()
    .into_bytes();

    for route in ["/groups/only-accounting/mcp", "/accounting/mcp"] {
        for (hdrs, body, label) in [
            (&sse_hdrs, &forbidden_listen, "SSE subscriptions/listen"),
            (
                &HashMap::new(),
                &forbidden_listen,
                "JSON subscriptions/listen",
            ),
            (&HashMap::new(), &forbidden_sub, "resources/subscribe"),
        ] {
            let (st, ct, _, resp_bytes) = ctx.handle_http("POST", route, hdrs, body);
            assert_eq!(st, 200);
            assert!(
                ct.contains("application/json"),
                "{label} on {route} must reject cross-scope URI with JSON-RPC error, not upgrade to SSE"
            );
            let resp = JsonValue::parse(&String::from_utf8_lossy(&resp_bytes)).unwrap();
            assert_eq!(
                resp["error"]["code"].as_i64(),
                Some(-32601),
                "{label} on {route} must return -32601 for cross-scope ext:// URI, got: {}",
                resp.to_string_compact()
            );
        }
    }

    // 2. Concurrent EventBus::publish maintains strict monotonic seq ordering in ring buffer
    let mut handles = Vec::new();
    for t in 0..8 {
        let bus = ctx.event_bus.clone();
        handles.push(std::thread::spawn(move || {
            for i in 0..16 {
                bus.publish("stress.tick", json!({ "t": t, "i": i }));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let snapshot = ctx.event_bus.since(0);
    assert!(!snapshot.is_empty());
    for pair in snapshot.windows(2) {
        assert!(
            pair[0].seq < pair[1].seq,
            "EventBus ring buffer must stay strictly monotonic: {} vs {}",
            pair[0].seq,
            pair[1].seq
        );
    }

    // 3. Post-restart / future Last-Event-ID (higher than latest_seq) must NOT permanently drop new events
    //    AND group-scoped skills must NOT leak to standalone /accounting/mcp listener
    let (addr, shutdown_tx, server_handle) = spawn_test_async_gateway(ctx.clone()).await;
    let svc_session = HttpUpstreamSession::new(
        "post-restart-svc",
        format!("http://{}/accounting/mcp", addr),
        None,
        BTreeMap::new(),
        SessionMode::Stateless,
        PathBuf::new(),
        3_000,
        true,
    )
    .with_stateless_auth(true);
    let mut svc_stream = svc_session
        .open_subscription_stream_async(Some("999999"))
        .await
        .expect("open SSE with future Last-Event-ID");

    // Publish a skill scoped to a different group -> /accounting/mcp must NOT receive it
    ctx.event_bus.publish(
        "skills.saved",
        json!({ "slug": "other-grp-only", "group_slug": "other-grp" }),
    );
    // Publish a tool update on accounting -> /accounting/mcp MUST receive it (proving cursor didn't lock at 999999)
    ctx.event_bus.publish(
        "tool.updated",
        json!({ "server_name": "accounting", "tool_name": "refund" }),
    );

    let ev = tokio::time::timeout(Duration::from_secs(2), svc_stream.next_event())
        .await
        .expect("must receive event after future Last-Event-ID")
        .unwrap()
        .unwrap();
    let ev_json = JsonValue::parse(&ev.data).unwrap();
    assert_eq!(
        ev_json["method"].as_str(),
        Some("notifications/tools/list_changed"),
        "group-only skill event must not leak to service scope, and future Last-Event-ID must not lock cursor; got: {}",
        ev.data
    );
    drop(svc_stream);
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_handle).await;

    // 4. Exercise synchronous `stream_mcp_subscriptions_sync` live over blocking TcpListener via `handle_stream`
    let sync_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let sync_addr = sync_listener.local_addr().unwrap();
    let sync_ctx = ctx.clone();
    let sync_srv = std::thread::spawn(move || {
        if let Ok((stream, _)) = sync_listener.accept() {
            omni_mcp::server::handle_stream(stream, &sync_ctx);
        }
    });

    let mut client = std::net::TcpStream::connect(sync_addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{}}"#;
    let req = format!(
        "POST /omni/mcp HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    client.write_all(req.as_bytes()).unwrap();
    client.flush().unwrap();

    let mut reader = BufReader::new(client);
    let mut header_block = String::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
        header_block.push_str(&line);
    }
    assert!(header_block.starts_with("HTTP/1.1 200 OK"));
    assert!(header_block
        .to_ascii_lowercase()
        .contains("text/event-stream"));
    assert!(!header_block
        .to_ascii_lowercase()
        .contains("x-omni-internal-mcp-sse-scope"));

    ctx.event_bus
        .publish("registry.reloaded", json!({ "source": "sync-sse-test" }));

    let mut frame_lines = String::new();
    for _ in 0..6 {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        frame_lines.push_str(&line);
        if line.trim().is_empty() && frame_lines.contains("data:") {
            break;
        }
    }
    assert!(
        frame_lines.contains("notifications/tools/list_changed"),
        "sync SSE listener must push JSON-RPC notification frame, got: {frame_lines}"
    );
    drop(reader);
    // Trigger two writes across poll intervals so Windows loopback detects TCP FIN/RST promptly.
    for i in 0..3 {
        ctx.event_bus.publish(
            "registry.reloaded",
            json!({ "source": format!("sync-sse-close-{i}") }),
        );
        std::thread::sleep(Duration::from_millis(300));
    }
    let _ = sync_srv.join();
}

#[cfg(feature = "vfs")]
#[tokio::test]
async fn p0_4_remap_inodes_kind_change_merged_conflict_concurrent_open_reload_and_watch_flags() {
    use omni_mcp::extension::vfs_cli::parse_watch_flags;
    use omni_vfs::backend::{
        BoxFuture, CatalogSnapshot, ResourcePayload, ToolCallRequest, VfsBackend,
    };
    use omni_vfs::json::JsonValue as VfsJsonValue;
    use omni_vfs::{FileKind, ToolOutput, ToolStatus, Vfs};
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    // 1. parse_watch_flags validation & edge cases
    let (w, ms, rem) = parse_watch_flags(&[
        "/mnt/omni".into(),
        "--watch-catalog".into(),
        "--watch-interval-ms".into(),
        "250".into(),
    ])
    .unwrap();
    assert!(w);
    assert_eq!(ms, 250);
    assert_eq!(rem, vec!["/mnt/omni".to_string()]);

    let (w2, ms2, _) = parse_watch_flags(&["--watch-interval-ms=50".into()]).unwrap();
    assert!(!w2);
    assert_eq!(ms2, 100, "small positive intervals clamp to 100ms floor");

    assert!(parse_watch_flags(&["--watch-interval-ms".into()]).is_err());
    assert!(parse_watch_flags(&["--watch-interval-ms".into(), "0".into()]).is_err());
    assert!(parse_watch_flags(&["--watch-interval-ms=0".into()]).is_err());
    assert!(parse_watch_flags(&["--watch-interval-ms=abc".into()]).is_err());
    assert!(parse_watch_flags(&["--watch-interval-ms=--watch-interval-ms=500".into()]).is_err());

    // 2. Multi-server merged tree: canonical path keeps stable inode even when merged alias is
    //    conflict-renamed, AND kind change at same path allocates a new monotonic inode.
    struct NamedMutableBackend {
        name: String,
        snapshot: Mutex<CatalogSnapshot>,
    }

    impl VfsBackend for NamedMutableBackend {
        fn server_name(&self) -> &str {
            &self.name
        }
        fn discover_catalog(&self) -> BoxFuture<'_, Result<CatalogSnapshot, String>> {
            let snap = self.snapshot.lock().unwrap().clone();
            Box::pin(async move { Ok(snap) })
        }
        fn read_resource<'a>(
            &'a self,
            uri: &'a str,
        ) -> BoxFuture<'a, Result<ResourcePayload, String>> {
            let body = format!("payload:{}:{uri}", self.name).into_bytes();
            Box::pin(async move {
                Ok(ResourcePayload {
                    bytes: body,
                    mime: Some("text/plain".to_string()),
                    ttl: Some(Duration::from_secs(30)),
                })
            })
        }
        fn call_tool(&self, _req: ToolCallRequest) -> BoxFuture<'_, Result<ToolOutput, String>> {
            Box::pin(async move {
                Ok(ToolOutput {
                    bytes: b"{}".to_vec(),
                    status: ToolStatus::Json,
                })
            })
        }
    }

    let mk_tool = |name: &str| {
        VfsJsonValue::parse(&format!(
            r#"{{"name":"{name}","description":"d","inputSchema":{{"type":"object"}}}}"#
        ))
        .unwrap()
    };

    let srv_a = Arc::new(NamedMutableBackend {
        name: "a-srv".to_string(),
        snapshot: Mutex::new(CatalogSnapshot {
            tools: vec![mk_tool("only_a")],
            resources: vec![VfsJsonValue::parse(
                r#"{"uri":"doc://item","name":"item","mimeType":"text/plain","size":5}"#,
            )
            .unwrap()],
            skills: Vec::new(),
        }),
    });
    let srv_z = Arc::new(NamedMutableBackend {
        name: "z-srv".to_string(),
        snapshot: Mutex::new(CatalogSnapshot {
            tools: vec![mk_tool("ping")],
            resources: Vec::new(),
            skills: Vec::new(),
        }),
    });

    let vfs = Vfs::mount(
        vec![srv_a.clone(), srv_z.clone()],
        Path::new("/usr/bin/omni-fs-helper"),
        None,
    )
    .await
    .expect("mount merged vfs");

    let ino_z_ping_before = vfs.resolve_path("z-srv/tools/ping").unwrap();
    let ino_merged_ping_before = vfs.resolve_path("tools/ping").unwrap();
    assert_eq!(ino_z_ping_before, ino_merged_ping_before);

    let ino_doc_before = vfs.resolve_path("a-srv/resources/doc/item").unwrap();
    assert_eq!(vfs.attr(ino_doc_before, None).unwrap().kind, FileKind::File);

    // Now:
    // (a) a-srv ALSO adds `ping` -> merged alias renames `tools/ping` -> `tools/z-srv:ping`
    //     while `z-srv/tools/ping` stays at the exact same canonical path!
    // (b) a-srv changes `doc://item` from File (Resource) to Directory (`inode/directory`)!
    {
        let mut snap_a = srv_a.snapshot.lock().unwrap();
        snap_a.tools.push(mk_tool("ping"));
        snap_a.resources = vec![VfsJsonValue::parse(
            r#"{"uri":"doc://item","name":"item","mimeType":"inode/directory"}"#,
        )
        .unwrap()];
    }

    let gen2 = vfs.reload().await.expect("reload merged vfs");
    assert_eq!(gen2, 2);

    let ino_z_ping_after = vfs.resolve_path("z-srv/tools/ping").unwrap();
    let ino_merged_z_ping_after = vfs.resolve_path("tools/z-srv:ping").unwrap();
    assert_eq!(
        ino_z_ping_after, ino_z_ping_before,
        "unchanged canonical path z-srv/tools/ping must keep its stable inode even when merged alias renames on conflict"
    );
    assert_eq!(
        ino_merged_z_ping_after, ino_z_ping_before,
        "hard-link tools/z-srv:ping must share z-srv/tools/ping's stable inode"
    );

    let ino_doc_after = vfs.resolve_path("a-srv/resources/doc/item").unwrap();
    assert_eq!(
        vfs.attr(ino_doc_after, None).unwrap().kind,
        FileKind::Directory
    );
    assert_ne!(
        ino_doc_after, ino_doc_before,
        "node changing kind (File -> Directory) at same path must allocate a new inode"
    );
    assert!(ino_doc_after > ino_doc_before);

    // 3. Concurrent Vfs::open() + Vfs::reload() stress test (zero deadlocks, zero panics)
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let v = vfs.clone();
        tasks.push(tokio::spawn(async move {
            for _ in 0..15 {
                if let Ok(ino) = v.resolve_path("z-srv/tools/ping") {
                    if let Ok(opened) = v.open(ino).await {
                        let _ = v.read(ino, opened.fh, 0, 64);
                        v.release(ino, opened.fh);
                    }
                }
            }
        }));
    }
    for _ in 0..2 {
        let v = vfs.clone();
        tasks.push(tokio::spawn(async move {
            for _ in 0..5 {
                let _ = v.reload().await.expect("concurrent reload ok");
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(vfs.generation(), 12);
    assert_eq!(
        vfs.resolve_path("z-srv/tools/ping").unwrap(),
        ino_z_ping_before
    );
}

// ============================================================================
// Phase 3 Tests:
// 0. SubscriptionRegistry per-scope cap (1024)
// 1. P2-11: Live Pure-Rust Localhost Read-Only WebDAV VFS Adapter
// 2. P0-1: FUSE 7.31 fuse_wire + restricted 4 KiB ioctl ABI + REPLY_ACK
// ============================================================================

#[test]
fn phase3_subscription_registry_enforces_per_scope_cap() {
    use omni_mcp::server::{SubscriptionRegistry, MAX_SUBSCRIPTIONS_PER_SCOPE};

    assert_eq!(MAX_SUBSCRIPTIONS_PER_SCOPE, 1024);

    let reg = SubscriptionRegistry::new();
    assert_eq!(reg.max_per_scope(), MAX_SUBSCRIPTIONS_PER_SCOPE);

    for i in 0..MAX_SUBSCRIPTIONS_PER_SCOPE {
        assert!(
            reg.subscribe("scope-a", &format!("res://item/{i}")),
            "expected subscribe #{i} to succeed"
        );
    }
    assert_eq!(reg.list("scope-a").len(), MAX_SUBSCRIPTIONS_PER_SCOPE);

    // 1025th distinct URI in scope-a must be rejected; existing URI returns false cleanly
    assert!(!reg.subscribe("scope-a", "res://item/overflow"));
    assert!(!reg.subscribe("scope-a", "res://item/0"));
    assert_eq!(reg.list("scope-a").len(), MAX_SUBSCRIPTIONS_PER_SCOPE);

    // Unsubscribing one frees a slot in scope-a
    assert!(reg.unsubscribe("scope-a", "res://item/0"));
    assert!(reg.subscribe("scope-a", "res://item/replacement"));
    assert_eq!(reg.list("scope-a").len(), MAX_SUBSCRIPTIONS_PER_SCOPE);
    assert!(!reg.subscribe("scope-a", "res://item/overflow2"));

    // Independent scope-b has its own separate cap
    assert!(reg.subscribe("scope-b", "res://other/1"));
    assert!(reg.is_subscribed("scope-b", "res://other/1"));

    // Custom small cap + try_subscribe distinguishes idempotent re-subscribe vs cap overflow
    let small = SubscriptionRegistry::with_max_per_scope(3);
    assert_eq!(small.try_subscribe("g", "u1"), Ok(true));
    assert_eq!(small.try_subscribe("g", "u2"), Ok(true));
    assert_eq!(small.try_subscribe("g", "u3"), Ok(true));
    assert_eq!(
        small.try_subscribe("g", "u2"),
        Ok(false),
        "re-subscribing existing URI at cap must succeed idempotently"
    );
    assert!(
        small.try_subscribe("g", "u4").is_err(),
        "new URI past cap must return Err"
    );
    assert!(!small.subscribe("g", "u4"));
    assert_eq!(small.list("g").len(), 3);
}

#[cfg(feature = "vfs")]
#[tokio::test]
async fn p2_11_webdav_live_options_propfind_get_range_405_traversal_and_exec() {
    use omni_mcp::extension::vfs_cli::parse_webdav_flags;
    use omni_mcp::extension::vfs_webdav::{
        decode_and_validate_path, parse_byte_range, spawn_webdav_server, xml_escape, WebDavConfig,
    };
    use omni_vfs::backend::{
        BoxFuture, CatalogSnapshot, ResourcePayload, ToolCallRequest, VfsBackend,
    };
    use omni_vfs::json::JsonValue as VfsJsonValue;
    use omni_vfs::{ToolOutput, ToolStatus, Vfs};
    use std::path::Path;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    struct WebDavTestBackend;

    impl VfsBackend for WebDavTestBackend {
        fn server_name(&self) -> &str {
            "webdav-test"
        }

        fn discover_catalog(&self) -> BoxFuture<'_, Result<CatalogSnapshot, String>> {
            Box::pin(async {
                Ok(CatalogSnapshot {
                    tools: vec![
                        VfsJsonValue::parse(
                            r#"{"name":"echo_tool","description":"Echo tool","inputSchema":{"type":"object","properties":{"msg":{"type":"string"}}}}"#,
                        )
                        .unwrap(),
                        VfsJsonValue::parse(
                            r#"{"name":"a&b<c> tool","description":"XML chars tool","inputSchema":{"type":"object","properties":{}}}"#,
                        )
                        .unwrap(),
                    ],
                    resources: vec![
                        VfsJsonValue::parse(
                            r#"{"uri":"doc://hello.txt","name":"hello.txt","mimeType":"text/plain; charset=utf-8","size":11}"#,
                        )
                        .unwrap(),
                        VfsJsonValue::parse(
                            r#"{"uri":"doc://a&b<c> name.txt","name":"a&b<c> name.txt","mimeType":"text/plain; tag=<a&b>","size":4}"#,
                        )
                        .unwrap(),
                    ],
                    skills: Vec::new(),
                })
            })
        }

        fn read_resource<'a>(
            &'a self,
            uri: &'a str,
        ) -> BoxFuture<'a, Result<ResourcePayload, String>> {
            let uri = uri.to_string();
            Box::pin(async move {
                match uri.as_str() {
                    "doc://hello.txt" => Ok(ResourcePayload {
                        bytes: b"hello world".to_vec(),
                        mime: Some("text/plain; charset=utf-8".to_string()),
                        ttl: None,
                    }),
                    "doc://a&b<c> name.txt" => Ok(ResourcePayload {
                        bytes: b"xml!".to_vec(),
                        mime: Some("text/plain".to_string()),
                        ttl: None,
                    }),
                    other => Err(format!("not found: {other}")),
                }
            })
        }

        fn call_tool(&self, req: ToolCallRequest) -> BoxFuture<'_, Result<ToolOutput, String>> {
            Box::pin(async move {
                let msg = req
                    .arguments
                    .get("msg")
                    .and_then(|v| v.as_str())
                    .unwrap_or("none");
                let mut out = VfsJsonValue::object();
                out.insert("tool", VfsJsonValue::from(req.name.as_str()));
                out.insert("msg", VfsJsonValue::from(msg));
                out.insert("secret", VfsJsonValue::from("omit-me"));
                if let Some(fields) = req.projection {
                    let mut projected = VfsJsonValue::object();
                    for f in fields {
                        if let Some(v) = out.get(&f) {
                            projected.insert(&f, v.clone());
                        }
                    }
                    out = projected;
                }
                Ok(ToolOutput {
                    bytes: out.to_string_compact().into_bytes(),
                    status: ToolStatus::Json,
                })
            })
        }
    }

    async fn send_http(
        addr: std::net::SocketAddr,
        method: &str,
        target: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, HashMap<String, String>, Vec<u8>) {
        let mut stream = TcpStream::connect(addr).await.expect("connect webdav");
        let mut req = format!(
            "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        if !body.is_empty() {
            stream.write_all(body).await.unwrap();
        }
        stream.flush().await.unwrap();

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP response header boundary");
        let head_str = std::str::from_utf8(&raw[..split]).unwrap();
        let mut lines = head_str.split("\r\n");
        let status_line = lines.next().unwrap();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        (status, headers, raw[split + 4..].to_vec())
    }

    // Unit helpers
    assert_eq!(xml_escape("a&b<c>\"d'"), "a&amp;b&lt;c&gt;&quot;d&apos;");
    assert!(decode_and_validate_path("/../etc/passwd").is_err());
    assert!(decode_and_validate_path("/tools/%2e%2e/secret").is_err());
    assert!(decode_and_validate_path("/tools/%5csecret").is_err());
    assert!(decode_and_validate_path("/tools/%ZZ").is_err());
    assert!(decode_and_validate_path("/tools/%00bad").is_err());
    assert_eq!(parse_byte_range("bytes=0-4", 11), Some((0, 4)));
    assert_eq!(parse_byte_range("bytes=6-", 11), Some((6, 10)));
    assert_eq!(parse_byte_range("bytes=-5", 11), Some((6, 10)));
    assert!(parse_byte_range("bytes=20-25", 11).is_none());
    assert!(parse_byte_range("bytes=5-2", 11).is_none());
    assert!(parse_byte_range("bytes=0-0", 0).is_none());

    // CLI flag parser unit checks
    let (p, m, e) = parse_webdav_flags(&[
        "--port".into(),
        "9099".into(),
        "--mount".into(),
        "Z:".into(),
        "--no-exec".into(),
    ])
    .unwrap();
    assert_eq!(p, 9099);
    assert_eq!(m.as_deref(), Some("Z:"));
    assert!(!e);
    assert!(parse_webdav_flags(&["--port".into(), "not-a-port".into()]).is_err());
    assert!(parse_webdav_flags(&["--unknown".into()]).is_err());

    let vfs = Vfs::mount(
        vec![Arc::new(WebDavTestBackend)],
        Path::new("/usr/bin/omni-fs-helper"),
        None,
    )
    .await
    .expect("mount webdav vfs");

    let server = spawn_webdav_server(vfs.clone(), WebDavConfig::new(0))
        .await
        .expect("spawn webdav server");
    let addr = server.local_addr();
    assert!(addr.ip().is_loopback());
    let token = server.exec_token().expect("ephemeral token").to_string();
    assert_eq!(token.len(), 64);

    // 1. OPTIONS
    let (st, hdrs, _) = send_http(addr, "OPTIONS", "/", &[], &[]).await;
    assert_eq!(st, 200);
    assert_eq!(hdrs.get("dav").map(String::as_str), Some("1"));
    let allow = hdrs.get("allow").expect("Allow header");
    for m in ["OPTIONS", "PROPFIND", "GET", "HEAD", "POST"] {
        assert!(allow.contains(m), "Allow header missing {m}: {allow}");
    }

    // 2. PROPFIND Depth: 0 vs Depth: 1 + XML escaping + Depth: infinity -> 403
    let (st0, hdrs0, body0) = send_http(addr, "PROPFIND", "/", &[("Depth", "0")], &[]).await;
    assert_eq!(st0, 207);
    assert!(hdrs0["content-type"].contains("application/xml"));
    let xml0 = String::from_utf8(body0).unwrap();
    assert!(xml0.contains("<D:multistatus xmlns:D=\"DAV:\">"));
    assert_eq!(xml0.matches("<D:response>").count(), 1);

    let (st1, _, body1) =
        send_http(addr, "PROPFIND", "/resources/doc", &[("Depth", "1")], &[]).await;
    assert_eq!(st1, 207);
    let xml1 = String::from_utf8(body1).unwrap();
    assert!(xml1.contains("hello.txt"));
    assert!(
        xml1.contains("<D:getcontenttype>text/plain; tag=&lt;a&amp;b&gt;</D:getcontenttype>"),
        "PROPFIND XML properties must escape <, >, &: {xml1}"
    );
    assert!(
        xml1.contains("<D:href>/resources/doc/a%2526b%253Cc%253E%2520name.txt</D:href>"),
        "href must be percent-encoded losslessly: {xml1}"
    );
    assert!(
        xml1.contains("&quot;g1-"),
        "PROPFIND ETag must be XML-escaped and include generation: {xml1}"
    );

    let (st_inf, _, _) = send_http(addr, "PROPFIND", "/", &[("Depth", "infinity")], &[]).await;
    assert_eq!(st_inf, 403);

    // 3. GET + HEAD + Range 206 + Range 416 + ETag generation update across reload
    let (st_get, hdrs_get, body_get) =
        send_http(addr, "GET", "/resources/doc/hello.txt", &[], &[]).await;
    assert_eq!(st_get, 200);
    assert_eq!(body_get, b"hello world");
    assert_eq!(
        hdrs_get.get("content-length").map(String::as_str),
        Some("11")
    );
    assert_eq!(
        hdrs_get.get("content-type").map(String::as_str),
        Some("text/plain; charset=utf-8")
    );
    let etag_gen1 = hdrs_get.get("etag").expect("ETag").clone();
    assert!(etag_gen1.contains("g1-"));

    let (st_head, hdrs_head, body_head) =
        send_http(addr, "HEAD", "/resources/doc/hello.txt", &[], &[]).await;
    assert_eq!(st_head, 200);
    assert_eq!(
        hdrs_head.get("content-length").map(String::as_str),
        Some("11")
    );
    assert!(body_head.is_empty());

    // Percent-encoded filename round-trip (`tools/a%26b%3Cc%3E%20tool` & `resources/doc/a%26b%3Cc%3E%20name.txt`)
    let (st_sp_tool, _, body_sp_tool) =
        send_http(addr, "GET", "/tools/a%2526b%253Cc%253E%2520tool", &[], &[]).await;
    assert_eq!(st_sp_tool, 200);
    assert!(body_sp_tool.starts_with(b"#!/"));

    let (st_sp, _, body_sp) = send_http(
        addr,
        "GET",
        "/resources/doc/a%2526b%253Cc%253E%2520name.txt",
        &[],
        &[],
    )
    .await;
    assert_eq!(st_sp, 200);
    assert_eq!(body_sp, b"xml!");

    // Range 206 Partial Content
    let (st_r1, hdrs_r1, body_r1) = send_http(
        addr,
        "GET",
        "/resources/doc/hello.txt",
        &[("Range", "bytes=0-4")],
        &[],
    )
    .await;
    assert_eq!(st_r1, 206);
    assert_eq!(body_r1, b"hello");
    assert_eq!(
        hdrs_r1.get("content-range").map(String::as_str),
        Some("bytes 0-4/11")
    );

    let (st_r2, _, body_r2) = send_http(
        addr,
        "GET",
        "/resources/doc/hello.txt",
        &[("Range", "bytes=-5")],
        &[],
    )
    .await;
    assert_eq!(st_r2, 206);
    assert_eq!(body_r2, b"world");

    // Range 416 Range Not Satisfiable
    let (st_416, hdrs_416, _) = send_http(
        addr,
        "GET",
        "/resources/doc/hello.txt",
        &[("Range", "bytes=99-120")],
        &[],
    )
    .await;
    assert_eq!(st_416, 416);
    assert_eq!(
        hdrs_416.get("content-range").map(String::as_str),
        Some("bytes */11")
    );

    // Reload increments vfs.generation() -> ETag changes cleanly
    assert_eq!(vfs.reload().await.unwrap(), 2);
    let (st_g2, hdrs_g2, _) = send_http(addr, "GET", "/resources/doc/hello.txt", &[], &[]).await;
    assert_eq!(st_g2, 200);
    let etag_gen2 = hdrs_g2.get("etag").expect("ETag gen2");
    assert!(etag_gen2.contains("g2-"));
    assert_ne!(etag_gen1, *etag_gen2);

    // 4. All write methods strictly return 405 Method Not Allowed
    for write_method in [
        "PUT",
        "DELETE",
        "MKCOL",
        "COPY",
        "MOVE",
        "PROPPATCH",
        "LOCK",
        "UNLOCK",
    ] {
        let (st_w, hdrs_w, _) =
            send_http(addr, write_method, "/resources/doc/hello.txt", &[], b"x").await;
        assert_eq!(
            st_w, 405,
            "write method {write_method} must return 405 Method Not Allowed"
        );
        assert!(hdrs_w.contains_key("allow"));
    }

    // 5. Path traversal & malformed encoding rejection
    for bad_path in [
        "/../etc/passwd",
        "/resources/%2e%2e/tools",
        "/resources/%2E%2E/tools",
        "/resources/%5csecret",
    ] {
        let (st_bad, _, _) = send_http(addr, "GET", bad_path, &[], &[]).await;
        assert_eq!(st_bad, 403, "traversal {bad_path} must return 403");
    }
    let (st_mal, _, _) = send_http(addr, "GET", "/resources/%ZZ", &[], &[]).await;
    assert_eq!(st_mal, 400);

    // 6. POST /.omni/exec/<tool_path> auth & invocation + projection + 405 outside /.omni/exec/
    let (st_post_other, _, _) = send_http(addr, "POST", "/tools/echo_tool", &[], b"{}").await;
    assert_eq!(st_post_other, 405);

    let (st_unauth, _, _) =
        send_http(addr, "POST", "/.omni/exec/tools/echo_tool", &[], b"{}").await;
    assert_eq!(st_unauth, 401);

    let (st_wrong, _, _) = send_http(
        addr,
        "POST",
        "/.omni/exec/tools/echo_tool",
        &[("Authorization", "Bearer wrong-token")],
        b"{}",
    )
    .await;
    assert_eq!(st_wrong, 401);

    let auth_hdr = format!("Bearer {token}");
    let (st_ok, hdrs_ok, body_ok) = send_http(
        addr,
        "POST",
        "/.omni/exec/tools/echo_tool",
        &[
            ("Authorization", &auth_hdr),
            ("Content-Type", "application/json"),
            ("X-Omni-Project", "tool,msg"),
        ],
        br#"{"msg":"hi-webdav"}"#,
    )
    .await;
    assert_eq!(st_ok, 200);
    assert_eq!(
        hdrs_ok.get("x-omni-tool-status").map(String::as_str),
        Some("json")
    );
    let exec_json = JsonValue::parse(&String::from_utf8(body_ok).unwrap()).unwrap();
    assert_eq!(exec_json["tool"].as_str(), Some("echo_tool"));
    assert_eq!(exec_json["msg"].as_str(), Some("hi-webdav"));
    assert!(
        exec_json.get("secret").is_none(),
        "X-Omni-Project must strip unprojected fields"
    );

    server.shutdown().await;

    // 7. Disabled exec_token rejects POST /.omni/exec/... with 403 Forbidden
    let no_exec_server =
        spawn_webdav_server(vfs.clone(), WebDavConfig::new(0).with_exec_token(None))
            .await
            .unwrap();
    let (st_disabled, _, _) = send_http(
        no_exec_server.local_addr(),
        "POST",
        "/.omni/exec/tools/echo_tool",
        &[("Authorization", &auth_hdr)],
        b"{}",
    )
    .await;
    assert_eq!(st_disabled, 403);
    no_exec_server.shutdown().await;

    // 8. Adversarial HTTP/1.1 hardening: keep-alive pipelining, chunked POST, 431 header cap,
    //    413 body cap, TE+CL & duplicate CL smuggling (400), Host DNS rebinding (403), %2f smuggling (403)
    let mut strict_cfg = WebDavConfig::new(0);
    strict_cfg.max_header_bytes = 256;
    strict_cfg.max_body_bytes = 64;
    let strict_token = strict_cfg.exec_token.clone().unwrap();
    let strict_srv = spawn_webdav_server(vfs, strict_cfg).await.unwrap();
    let saddr = strict_srv.local_addr();

    // 8a. Keep-alive pipelining: 2 requests in one write -> 2 responses
    {
        let mut s = TcpStream::connect(saddr).await.unwrap();
        let pipelined = b"OPTIONS / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nGET /resources/doc/hello.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        s.write_all(pipelined).await.unwrap();
        s.flush().await.unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert_eq!(
            text.matches("HTTP/1.1 200 OK").count(),
            2,
            "pipelined keep-alive must return two 200 OK responses: {text}"
        );
        assert!(text.ends_with("hello world"));
    }

    // 8b. Chunked POST /.omni/exec/...
    {
        let mut s = TcpStream::connect(saddr).await.unwrap();
        let chunk_body = br#"{"msg":"chunked"}"#;
        let req = format!(
            "POST /.omni/exec/tools/echo_tool HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {strict_token}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            chunk_body.len(),
            std::str::from_utf8(chunk_body).unwrap()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 200 OK"),
            "chunked exec failed: {text}"
        );
        assert!(text.contains("\"msg\":\"chunked\""));
    }

    // 8c. Oversized header arriving in a single TCP read -> 431
    {
        let mut s = TcpStream::connect(saddr).await.unwrap();
        let big_hdr = "X".repeat(300);
        let req = format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: {big_hdr}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 431"),
            "oversized header in single packet must return 431: {text}"
        );
    }

    // 8d. Oversized Content-Length -> 413
    {
        let mut s = TcpStream::connect(saddr).await.unwrap();
        let req = "POST /.omni/exec/tools/echo_tool HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 200\r\nConnection: close\r\n\r\n";
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 413"),
            "oversized body must return 413: {text}"
        );
    }

    // 8e. TE + CL smuggling and duplicate conflicting Content-Length -> 400
    for smuggle in [
        "POST /.omni/exec/tools/echo_tool HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\nConnection: close\r\n\r\n0\r\n\r\n",
        "POST /.omni/exec/tools/echo_tool HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 4\r\nConnection: close\r\n\r\n{}",
    ] {
        let mut s = TcpStream::connect(saddr).await.unwrap();
        s.write_all(smuggle.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 400"),
            "smuggled request must return 400: {text}"
        );
    }

    // 8f. DNS rebinding non-loopback Host -> 403 & %2f smuggling -> 403
    {
        let mut s = TcpStream::connect(saddr).await.unwrap();
        s.write_all(b"GET /resources/doc/hello.txt HTTP/1.1\r\nHost: evil.example:8080\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 403"),
            "non-loopback Host must return 403: {text}"
        );
    }
    let (st_slash, _, _) = send_http(saddr, "GET", "/resources/doc/..%2fhello.txt", &[], &[]).await;
    assert_eq!(st_slash, 403);

    strict_srv.shutdown().await;
}

#[cfg(all(feature = "vfs-fuse", feature = "vfs-virtiofs"))]
#[tokio::test]
async fn p0_1_fuse_wire_gateway_roundtrip_and_virtiofs_reply_ack() {
    use omni_mcp::extension::vfs_bridge::{OmniGatewayVfsBackend, VfsMutationPolicy, VfsScope};
    use omni_vfs::{Vfs, ROOT};
    use omni_vfs_ioctl::fuse_wire::{
        dispatch_fuse_frame, encode_fuse_request, FuseOutHeader, EROFS, FUSE_DESTROY, FUSE_GETATTR,
        FUSE_GETXATTR, FUSE_INIT, FUSE_IOCTL, FUSE_IOCTL_IN_LEN, FUSE_IOCTL_OUT_LEN,
        FUSE_LISTXATTR, FUSE_LOOKUP, FUSE_OPEN, FUSE_OUT_HEADER_LEN, FUSE_READ, FUSE_READDIR,
        FUSE_READDIRPLUS, FUSE_RELEASE, FUSE_WRITE,
    };
    use omni_vfs_ioctl::{
        InvocationTable, IoctlChunk, IoctlExecResult, IOCTL_CHUNK_DATA_LEN, IOCTL_CHUNK_SIZE,
        IOCTL_CMD_EXEC, IOCTL_CMD_READ_OUTPUT, IOCTL_CMD_WRITE_INPUT, IOCTL_EXEC_RESULT_SIZE,
    };
    use omni_virtiofs::{
        handle_vhost_user_control, VhostUserMsgHeader, VHOST_USER_SET_MEM_TABLE,
        VHOST_USER_SET_VRING_KICK,
    };
    use std::path::Path;
    use std::sync::Arc;

    // Mount live OmniGatewayVfsBackend over demo-seeded ProductionGatewayContext
    let ctx = Arc::new(make_ctx("p0-1-fuse-secret"));
    let backend = Arc::new(OmniGatewayVfsBackend::new(
        ctx.clone(),
        VfsScope::Fleet,
        VfsMutationPolicy::Allow,
        "fuse-agent",
    ));
    let vfs = Vfs::mount(vec![backend], Path::new("/usr/local/bin/omni"), None)
        .await
        .expect("mount gateway vfs");
    let inv = InvocationTable::new();

    // INIT
    let mut init_in = Vec::new();
    init_in.extend_from_slice(&7u32.to_le_bytes());
    init_in.extend_from_slice(&31u32.to_le_bytes());
    init_in.extend_from_slice(&(128 * 1024u32).to_le_bytes());
    init_in.extend_from_slice(&0u32.to_le_bytes());
    let init_r = dispatch_fuse_frame(&vfs, &inv, &encode_fuse_request(FUSE_INIT, 1, 0, &init_in))
        .await
        .unwrap();
    assert_eq!(FuseOutHeader::from_le_bytes(&init_r).unwrap().error, 0);

    // LOOKUP tools -> generation == 1; reload -> generation == 2
    let lk1 = dispatch_fuse_frame(
        &vfs,
        &inv,
        &encode_fuse_request(FUSE_LOOKUP, 2, ROOT, b"tools\0"),
    )
    .await
    .unwrap();
    assert_eq!(FuseOutHeader::from_le_bytes(&lk1).unwrap().error, 0);
    let tools_ino = u64::from_le_bytes(
        lk1[FUSE_OUT_HEADER_LEN..FUSE_OUT_HEADER_LEN + 8]
            .try_into()
            .unwrap(),
    );
    let gen1 = u64::from_le_bytes(
        lk1[FUSE_OUT_HEADER_LEN + 8..FUSE_OUT_HEADER_LEN + 16]
            .try_into()
            .unwrap(),
    );
    assert_eq!(gen1, 1);

    assert_eq!(vfs.reload().await.unwrap(), 2);
    let lk2 = dispatch_fuse_frame(
        &vfs,
        &inv,
        &encode_fuse_request(FUSE_LOOKUP, 3, ROOT, b"tools\0"),
    )
    .await
    .unwrap();
    let gen2 = u64::from_le_bytes(
        lk2[FUSE_OUT_HEADER_LEN + 8..FUSE_OUT_HEADER_LEN + 16]
            .try_into()
            .unwrap(),
    );
    assert_eq!(gen2, 2);

    // GETATTR + READDIR + READDIRPLUS
    let ga = dispatch_fuse_frame(
        &vfs,
        &inv,
        &encode_fuse_request(FUSE_GETATTR, 4, tools_ino, &[0u8; 16]),
    )
    .await
    .unwrap();
    assert_eq!(FuseOutHeader::from_le_bytes(&ga).unwrap().error, 0);

    let mut rd_in = vec![0u8; 40];
    rd_in[16..20].copy_from_slice(&8192u32.to_le_bytes());
    let rd = dispatch_fuse_frame(
        &vfs,
        &inv,
        &encode_fuse_request(FUSE_READDIR, 5, tools_ino, &rd_in),
    )
    .await
    .unwrap();
    assert_eq!(FuseOutHeader::from_le_bytes(&rd).unwrap().error, 0);
    assert!(rd.len() > FUSE_OUT_HEADER_LEN);

    let rdp = dispatch_fuse_frame(
        &vfs,
        &inv,
        &encode_fuse_request(FUSE_READDIRPLUS, 6, tools_ino, &rd_in),
    )
    .await
    .unwrap();
    assert_eq!(FuseOutHeader::from_le_bytes(&rdp).unwrap().error, 0);
    assert!(rdp.len() > FUSE_OUT_HEADER_LEN);

    // Pick first executable tool in /tools, OPEN -> READ script -> LISTXATTR/GETXATTR -> IOCTL EXEC -> RELEASE
    let first_tool = vfs
        .readdir(tools_ino, 0)
        .unwrap()
        .find(|e| e.name != "." && e.name != "..")
        .expect("demo seed has at least one tool");
    let open_r = dispatch_fuse_frame(
        &vfs,
        &inv,
        &encode_fuse_request(FUSE_OPEN, 7, first_tool.ino, &[0u8; 8]),
    )
    .await
    .unwrap();
    assert_eq!(FuseOutHeader::from_le_bytes(&open_r).unwrap().error, 0);
    let fh = u64::from_le_bytes(
        open_r[FUSE_OUT_HEADER_LEN..FUSE_OUT_HEADER_LEN + 8]
            .try_into()
            .unwrap(),
    );

    let mut read_in = vec![0u8; 40];
    read_in[0..8].copy_from_slice(&fh.to_le_bytes());
    read_in[16..20].copy_from_slice(&256u32.to_le_bytes());
    let script_r = dispatch_fuse_frame(
        &vfs,
        &inv,
        &encode_fuse_request(FUSE_READ, 8, first_tool.ino, &read_in),
    )
    .await
    .unwrap();
    assert!(
        script_r[FUSE_OUT_HEADER_LEN..].starts_with(b"#!/"),
        "tool file must expose helper shebang script"
    );

    let mut lx_in = [0u8; 8];
    lx_in[0..4].copy_from_slice(&512u32.to_le_bytes());
    let lx_r = dispatch_fuse_frame(
        &vfs,
        &inv,
        &encode_fuse_request(FUSE_LISTXATTR, 9, first_tool.ino, &lx_in),
    )
    .await
    .unwrap();
    assert_eq!(FuseOutHeader::from_le_bytes(&lx_r).unwrap().error, 0);

    let mut gx_in = Vec::new();
    gx_in.extend_from_slice(&256u32.to_le_bytes());
    gx_in.extend_from_slice(&0u32.to_le_bytes());
    gx_in.extend_from_slice(b"user.mcp.name\0");
    let gx_r = dispatch_fuse_frame(
        &vfs,
        &inv,
        &encode_fuse_request(FUSE_GETXATTR, 10, first_tool.ino, &gx_in),
    )
    .await
    .unwrap();
    assert_eq!(FuseOutHeader::from_le_bytes(&gx_r).unwrap().error, 0);
    assert!(!gx_r[FUSE_OUT_HEADER_LEN..].is_empty());

    // Restricted inline 4 KiB ioctl WRITE_INPUT -> EXEC -> READ_OUTPUT
    let mut wchunk = IoctlChunk {
        len: 2,
        offset: 0,
        data: [0u8; IOCTL_CHUNK_DATA_LEN],
    };
    wchunk.data[..2].copy_from_slice(b"{}");
    let mut ioctl_w = Vec::with_capacity(FUSE_IOCTL_IN_LEN + IOCTL_CHUNK_SIZE);
    ioctl_w.extend_from_slice(&fh.to_le_bytes());
    ioctl_w.extend_from_slice(&0u32.to_le_bytes());
    ioctl_w.extend_from_slice(&IOCTL_CMD_WRITE_INPUT.to_le_bytes());
    ioctl_w.extend_from_slice(&0u64.to_le_bytes());
    ioctl_w.extend_from_slice(&(IOCTL_CHUNK_SIZE as u32).to_le_bytes());
    ioctl_w.extend_from_slice(&0u32.to_le_bytes());
    ioctl_w.extend_from_slice(&wchunk.to_le_bytes());
    let w_r = dispatch_fuse_frame(
        &vfs,
        &inv,
        &encode_fuse_request(FUSE_IOCTL, 11, first_tool.ino, &ioctl_w),
    )
    .await
    .unwrap();
    assert_eq!(FuseOutHeader::from_le_bytes(&w_r).unwrap().error, 0);

    let mut ioctl_e = Vec::with_capacity(FUSE_IOCTL_IN_LEN);
    ioctl_e.extend_from_slice(&fh.to_le_bytes());
    ioctl_e.extend_from_slice(&0u32.to_le_bytes());
    ioctl_e.extend_from_slice(&IOCTL_CMD_EXEC.to_le_bytes());
    ioctl_e.extend_from_slice(&0u64.to_le_bytes());
    ioctl_e.extend_from_slice(&0u32.to_le_bytes());
    ioctl_e.extend_from_slice(&(IOCTL_EXEC_RESULT_SIZE as u32).to_le_bytes());
    let e_r = dispatch_fuse_frame(
        &vfs,
        &inv,
        &encode_fuse_request(FUSE_IOCTL, 12, first_tool.ino, &ioctl_e),
    )
    .await
    .unwrap();
    assert_eq!(FuseOutHeader::from_le_bytes(&e_r).unwrap().error, 0);
    let exec_res =
        IoctlExecResult::from_le_bytes(&e_r[FUSE_OUT_HEADER_LEN + FUSE_IOCTL_OUT_LEN..]).unwrap();
    assert!(exec_res.total_len > 0);

    let rchunk_req = IoctlChunk {
        len: IOCTL_CHUNK_DATA_LEN as u32,
        offset: 0,
        data: [0u8; IOCTL_CHUNK_DATA_LEN],
    };
    let mut ioctl_r = Vec::with_capacity(FUSE_IOCTL_IN_LEN + IOCTL_CHUNK_SIZE);
    ioctl_r.extend_from_slice(&fh.to_le_bytes());
    ioctl_r.extend_from_slice(&0u32.to_le_bytes());
    ioctl_r.extend_from_slice(&IOCTL_CMD_READ_OUTPUT.to_le_bytes());
    ioctl_r.extend_from_slice(&0u64.to_le_bytes());
    ioctl_r.extend_from_slice(&(IOCTL_CHUNK_SIZE as u32).to_le_bytes());
    ioctl_r.extend_from_slice(&(IOCTL_CHUNK_SIZE as u32).to_le_bytes());
    ioctl_r.extend_from_slice(&rchunk_req.to_le_bytes());
    let ro_r = dispatch_fuse_frame(
        &vfs,
        &inv,
        &encode_fuse_request(FUSE_IOCTL, 13, first_tool.ino, &ioctl_r),
    )
    .await
    .unwrap();
    assert_eq!(FuseOutHeader::from_le_bytes(&ro_r).unwrap().error, 0);
    let out_chunk =
        IoctlChunk::from_le_bytes(&ro_r[FUSE_OUT_HEADER_LEN + FUSE_IOCTL_OUT_LEN..]).unwrap();
    assert!(out_chunk.len > 0);

    // RELEASE + -EROFS + DESTROY
    let rel_r = dispatch_fuse_frame(
        &vfs,
        &inv,
        &encode_fuse_request(FUSE_RELEASE, 14, first_tool.ino, &fh.to_le_bytes()),
    )
    .await
    .unwrap();
    assert_eq!(FuseOutHeader::from_le_bytes(&rel_r).unwrap().error, 0);

    let erofs_r = dispatch_fuse_frame(
        &vfs,
        &inv,
        &encode_fuse_request(FUSE_WRITE, 15, first_tool.ino, &[]),
    )
    .await
    .unwrap();
    assert_eq!(
        FuseOutHeader::from_le_bytes(&erofs_r).unwrap().error,
        -EROFS
    );

    let dest_r = dispatch_fuse_frame(&vfs, &inv, &encode_fuse_request(FUSE_DESTROY, 16, 0, &[]))
        .await
        .unwrap();
    assert_eq!(FuseOutHeader::from_le_bytes(&dest_r).unwrap().error, 0);

    // REPLY_ACK cross-check on omni-virtiofs
    let (_, ack1) = handle_vhost_user_control(
        VhostUserMsgHeader::new(VHOST_USER_SET_MEM_TABLE, false, 8).with_need_reply(),
        &[0u8; 8],
    )
    .expect("SET_MEM_TABLE REPLY_ACK");
    assert_eq!(u64::from_le_bytes(ack1.try_into().unwrap()), 0);
    let (_, ack2) = handle_vhost_user_control(
        VhostUserMsgHeader::new(VHOST_USER_SET_VRING_KICK, false, 8).with_need_reply(),
        &[0u8; 8],
    )
    .expect("SET_VRING_KICK REPLY_ACK");
    assert_eq!(u64::from_le_bytes(ack2.try_into().unwrap()), 0);
}

// ============================================================================
// PHASE 4 TESTS (P1-5, P2-9, P2-10, P2-12)
// ============================================================================

fn spawn_one_shot_http_server<F>(max_requests: usize, handler: F) -> String
where
    F: Fn(&str, &str, &HashMap<String, String>, &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>)
        + Send
        + Sync
        + 'static,
{
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock tcp listener");
    let addr = listener.local_addr().unwrap();
    let handler = std::sync::Arc::new(handler);
    std::thread::spawn(move || {
        for _ in 0..max_requests {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            loop {
                let n = stream.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos);
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        for line in head.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(he) = header_end {
                    if buf.len() >= he + 4 + content_len {
                        break;
                    }
                }
            }
            let Some(he) = header_end else {
                continue;
            };
            let head_str = String::from_utf8_lossy(&buf[..he]).to_string();
            let mut lines = head_str.lines();
            let req_line = lines.next().unwrap_or("");
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let path = parts.next().unwrap_or("/").to_string();
            let mut hdrs = HashMap::new();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
            let body = &buf[he + 4..(he + 4 + content_len).min(buf.len())];
            let (status, resp_hdrs, resp_body) = handler(&method, &path, &hdrs, body);
            let mut resp = format!("HTTP/1.1 {} OK\r\nConnection: close\r\n", status);
            let has_te = resp_hdrs
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));
            if !has_te {
                resp.push_str(&format!("Content-Length: {}\r\n", resp_body.len()));
            }
            for (k, v) in resp_hdrs {
                resp.push_str(&format!("{}: {}\r\n", k, v));
            }
            resp.push_str("\r\n");
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(&resp_body);
            let _ = stream.flush();
        }
    });
    format!("http://127.0.0.1:{}", addr.port())
}

#[test]
fn p1_5_http_blob_exchange_chunked_headers_and_cross_origin_redirect_auth_stripping() {
    use omni_mcp::storage::{decode_chunked_body, http_blob_exchange};
    use std::sync::{Arc, Mutex};

    // 1. Direct chunked decoder edge cases (chunk extensions + multiple chunks + trailers)
    let raw_chunked = b"5;ext=foo\r\nHello\r\n7\r\n, World\r\n0\r\nX-Trailer: ok\r\n\r\n";
    assert_eq!(decode_chunked_body(raw_chunked).unwrap(), b"Hello, World");
    assert_eq!(decode_chunked_body(b"0\r\n\r\n").unwrap(), b"");
    assert!(decode_chunked_body(b"ZZ\r\nbad\r\n").is_err());

    // 2. Origin B (cross-origin target): records whether Authorization was leaked
    let origin_b_seen_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let seen_b_clone = origin_b_seen_auth.clone();
    let origin_b = spawn_one_shot_http_server(2, move |_m, _p, hdrs, _b| {
        *seen_b_clone.lock().unwrap() = hdrs.get("authorization").cloned();
        let chunked_body = b"4\r\nblob\r\n5\r\n-data\r\n0\r\n\r\n".to_vec();
        (
            200,
            vec![
                ("Transfer-Encoding".to_string(), "chunked".to_string()),
                ("X-Origin-B".to_string(), "reached".to_string()),
            ],
            chunked_body,
        )
    });

    // 3. Origin A: serves chunked response, same-origin 307 (keeps auth), and cross-origin 307/302 (strips auth)
    let origin_a_same_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let same_auth_clone = origin_a_same_auth.clone();
    let origin_b_for_a = origin_b.clone();
    let origin_a = spawn_one_shot_http_server(5, move |_m, path, hdrs, _b| match path {
        "/same-redir" => (
            307,
            vec![("Location".to_string(), "/same-target".to_string())],
            Vec::new(),
        ),
        "/same-target" => {
            *same_auth_clone.lock().unwrap() = hdrs.get("authorization").cloned();
            (
                200,
                vec![(
                    "Docker-Content-Digest".to_string(),
                    "sha256:abc".to_string(),
                )],
                b"same-origin-ok".to_vec(),
            )
        }
        "/cross-307" => (
            307,
            vec![("Location".to_string(), format!("{}/final", origin_b_for_a))],
            Vec::new(),
        ),
        "/cross-302" => (
            302,
            vec![("Location".to_string(), format!("{}/final2", origin_b_for_a))],
            Vec::new(),
        ),
        _ => (404, Vec::new(), b"not found".to_vec()),
    });

    let auth_hdrs = vec![(
        "Authorization".to_string(),
        "Bearer top-secret-token".to_string(),
    )];

    // Same-origin 307 preserves Authorization + captures lowercased headers
    let (st, hdrs, body) = http_blob_exchange(
        &format!("{}/same-redir", origin_a),
        "GET",
        &auth_hdrs,
        b"",
        3,
    )
    .expect("same-origin redirect must succeed");
    assert_eq!(st, 200);
    assert_eq!(body, b"same-origin-ok");
    assert_eq!(
        hdrs.get("docker-content-digest").map(String::as_str),
        Some("sha256:abc")
    );
    assert_eq!(
        origin_a_same_auth.lock().unwrap().as_deref(),
        Some("Bearer top-secret-token")
    );

    // Cross-origin 307 strips Authorization AND decodes chunked body
    let (st2, hdrs2, body2) = http_blob_exchange(
        &format!("{}/cross-307", origin_a),
        "GET",
        &auth_hdrs,
        b"",
        3,
    )
    .expect("cross-origin 307 redirect must succeed");
    assert_eq!(st2, 200);
    assert_eq!(body2, b"blob-data");
    assert_eq!(hdrs2.get("x-origin-b").map(String::as_str), Some("reached"));
    assert!(
        origin_b_seen_auth.lock().unwrap().is_none(),
        "Authorization header MUST be stripped on cross-origin 307 redirect"
    );

    // Cross-origin 302 also strips Authorization
    let (st3, _, body3) = http_blob_exchange(
        &format!("{}/cross-302", origin_a),
        "GET",
        &auth_hdrs,
        b"",
        3,
    )
    .expect("cross-origin 302 redirect must succeed");
    assert_eq!(st3, 200);
    assert_eq!(body3, b"blob-data");
    assert!(
        origin_b_seen_auth.lock().unwrap().is_none(),
        "Authorization header MUST be stripped on cross-origin 302 redirect"
    );
}

#[test]
fn p1_5_cached_credential_skew_iso8601_and_xml_extractor() {
    use omni_mcp::storage::{extract_xml_tag, parse_iso8601_epoch, CachedCredential};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // ISO-8601 parsing
    assert_eq!(parse_iso8601_epoch("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(
        parse_iso8601_epoch("2026-12-18T14:30:00Z"),
        parse_iso8601_epoch("2026-12-18T14:30:00.987654Z")
    );
    let utc = parse_iso8601_epoch("2026-06-15T12:00:00Z").unwrap();
    assert_eq!(parse_iso8601_epoch("2026-06-15T14:00:00+02:00"), Some(utc));
    assert_eq!(parse_iso8601_epoch("2026-06-15T07:00:00-05:00"), Some(utc));
    assert!(parse_iso8601_epoch("not-a-date").is_none());

    // Zero-dep XML extractor
    let sts_xml = r#"<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIAEXAMPLE123</AccessKeyId><SecretAccessKey>sec&amp;ret</SecretAccessKey><SessionToken>tok==123</SessionToken><Expiration>2030-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"#;
    assert_eq!(
        extract_xml_tag(sts_xml, "AccessKeyId").as_deref(),
        Some("ASIAEXAMPLE123")
    );
    assert_eq!(
        extract_xml_tag(sts_xml, "SecretAccessKey").as_deref(),
        Some("sec&ret")
    );
    assert_eq!(
        extract_xml_tag(sts_xml, "SessionToken").as_deref(),
        Some("tok==123")
    );
    assert_eq!(
        extract_xml_tag(sts_xml, "Expiration").as_deref(),
        Some("2030-01-01T00:00:00Z")
    );

    // CachedCredential 300s pre-expiry skew
    let cache = CachedCredential::<String>::new();
    let calls = AtomicUsize::new(0);
    let t1 = cache
        .get_or_refresh(1000, || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(("tok-v1".to_string(), 2000))
        })
        .unwrap();
    assert_eq!(t1, "tok-v1");
    // At t=1699 (1699 + 300 = 1999 < 2000) -> cache hit
    let t2 = cache
        .get_or_refresh(1699, || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(("tok-v2".to_string(), 3000))
        })
        .unwrap();
    assert_eq!(t2, "tok-v1");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // At t=1700 (1700 + 300 = 2000 >= 2000) -> refresh triggered
    let t3 = cache
        .get_or_refresh(1700, || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(("tok-v2".to_string(), 3000))
        })
        .unwrap();
    assert_eq!(t3, "tok-v2");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn p1_5_aws_eks_irsa_sigv4_gcp_gke_azure_aks_mock_token_exchange() {
    use omni_mcp::storage::{
        AzureBlobConfig, AzureFileBlobBackend, FileBlobBackend, GcsBlobConfig, GcsFileBlobBackend,
        S3BlobConfig, S3FileBlobBackend,
    };
    use std::sync::{Arc, Mutex};

    // 1. Verify SigV4 includes x-amz-security-token when session_token is present
    let sig_with_tok = S3FileBlobBackend::sign_sigv4_with_credentials(
        "ASIAEXAMPLE",
        "secret-key",
        Some("FwoGZXIvYXdzsession"),
        "us-west-2",
        "PUT",
        "s3.us-west-2.amazonaws.com",
        "/my-bucket/k.blob",
        &sha256_hex(b"hello"),
        "20261218T120000Z",
    );
    assert!(sig_with_tok
        .contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token"));
    let sig_no_tok = S3FileBlobBackend::sign_sigv4_with_credentials(
        "AKIAEXAMPLE",
        "secret-key",
        None,
        "us-west-2",
        "PUT",
        "s3.us-west-2.amazonaws.com",
        "/my-bucket/k.blob",
        &sha256_hex(b"hello"),
        "20261218T120000Z",
    );
    assert!(sig_no_tok.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date,"));

    // Create temp token files for EKS, IRSA, and AKS
    let tmp_dir =
        std::env::temp_dir().join(format!("omni-wi-{}", omni_mcp::models::generate_ulid()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let eks_tok_path = tmp_dir.join("eks-auth.jwt");
    let irsa_tok_path = tmp_dir.join("irsa-web-id.jwt");
    let aks_tok_path = tmp_dir.join("aks-federated.jwt");
    std::fs::write(&eks_tok_path, "eks-pod-identity-token-v1\n").unwrap();
    std::fs::write(&irsa_tok_path, "irsa-oidc-jwt-v1\n").unwrap();
    std::fs::write(&aks_tok_path, "aks-oidc-assertion-v1\n").unwrap();

    // Unified mock cloud server handling EKS, STS IRSA, S3, GKE metadata, GCS, Entra AKS, Azure Blob
    let blobs: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let captured_s3_sec_tok: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let captured_gcs_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let captured_az_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    let blobs_c = blobs.clone();
    let s3_tok_c = captured_s3_sec_tok.clone();
    let gcs_auth_c = captured_gcs_auth.clone();
    let az_auth_c = captured_az_auth.clone();

    let base_url = spawn_one_shot_http_server(20, move |method, path, hdrs, body| {
        if path == "/eks-creds" {
            assert_eq!(
                hdrs.get("authorization").map(String::as_str),
                Some("eks-pod-identity-token-v1")
            );
            return (
                200,
                vec![("Content-Type".to_string(), "application/json".to_string())],
                br#"{"AccessKeyId":"ASIAEKS1","SecretAccessKey":"eks-sec-1","Token":"eks-sess-1","Expiration":"2035-01-01T00:00:00Z"}"#.to_vec(),
            );
        }
        if path == "/sts" && method == "POST" {
            let body_s = String::from_utf8_lossy(body);
            assert!(body_s.contains("Action=AssumeRoleWithWebIdentity"));
            assert!(body_s.contains("WebIdentityToken=irsa-oidc-jwt-v1"));
            return (
                200,
                vec![("Content-Type".to_string(), "text/xml".to_string())],
                b"<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIAIRSA1</AccessKeyId><SecretAccessKey>irsa-sec-1</SecretAccessKey><SessionToken>irsa-sess-1</SessionToken><Expiration>2035-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>".to_vec(),
            );
        }
        if path == "/computeMetadata/v1/instance/service-accounts/default/token" {
            assert_eq!(
                hdrs.get("metadata-flavor").map(String::as_str),
                Some("Google")
            );
            return (
                200,
                vec![("Content-Type".to_string(), "application/json".to_string())],
                br#"{"access_token":"ya29.gke-wi-token","expires_in":3600,"token_type":"Bearer"}"#
                    .to_vec(),
            );
        }
        if path == "/tenant-abc/oauth2/v2.0/token" && method == "POST" {
            let body_s = String::from_utf8_lossy(body);
            assert!(body_s.contains("grant_type=client_credentials"));
            assert!(body_s.contains("client_id=client-xyz"));
            assert!(body_s.contains("client_assertion=aks-oidc-assertion-v1"));
            return (
                200,
                vec![("Content-Type".to_string(), "application/json".to_string())],
                br#"{"access_token":"eyJ.aks-wi-token","expires_in":3600}"#.to_vec(),
            );
        }
        if path.starts_with("/s3-bucket/") {
            *s3_tok_c.lock().unwrap() = hdrs.get("x-amz-security-token").cloned();
            assert!(hdrs
                .get("authorization")
                .map(|a| a.contains("x-amz-security-token"))
                .unwrap_or(false));
        } else if path.starts_with("/gcs-bucket/") {
            *gcs_auth_c.lock().unwrap() = hdrs.get("authorization").cloned();
        } else if path.starts_with("/az-container/") {
            *az_auth_c.lock().unwrap() = hdrs.get("authorization").cloned();
        }
        match method {
            "PUT" => {
                blobs_c
                    .lock()
                    .unwrap()
                    .insert(path.to_string(), body.to_vec());
                (200, Vec::new(), Vec::new())
            }
            "GET" => match blobs_c.lock().unwrap().get(path) {
                Some(b) => (200, Vec::new(), b.clone()),
                None => (404, Vec::new(), Vec::new()),
            },
            _ => (405, Vec::new(), Vec::new()),
        }
    });

    // 2. Test AWS EKS Pod Identity end-to-end
    let eks_s3 = S3FileBlobBackend::new(S3BlobConfig {
        endpoint: base_url.clone(),
        bucket: "s3-bucket".to_string(),
        region: "us-east-1".to_string(),
        access_key_id: String::new(),
        secret_access_key: String::new(),
        path_style: true,
    })
    .with_eks_pod_identity(
        format!("{}/eks-creds", base_url),
        Some(eks_tok_path.to_string_lossy().into_owned()),
    );
    eks_s3
        .put_bytes("eks.bin", b"eks-payload", "application/octet-stream")
        .expect("EKS Pod Identity S3 PUT");
    assert_eq!(eks_s3.get_bytes("eks.bin").unwrap(), b"eks-payload");
    assert_eq!(
        captured_s3_sec_tok.lock().unwrap().as_deref(),
        Some("eks-sess-1")
    );

    // 3. Test AWS IRSA end-to-end
    let irsa_s3 = S3FileBlobBackend::new(S3BlobConfig {
        endpoint: base_url.clone(),
        bucket: "s3-bucket".to_string(),
        region: "us-east-1".to_string(),
        access_key_id: String::new(),
        secret_access_key: String::new(),
        path_style: true,
    })
    .with_irsa(
        irsa_tok_path.to_string_lossy().into_owned(),
        "arn:aws:iam::123456789012:role/omni-irsa",
        Some(format!("{}/sts", base_url)),
    );
    irsa_s3
        .put_bytes("irsa.bin", b"irsa-payload", "application/octet-stream")
        .expect("IRSA S3 PUT");
    assert_eq!(irsa_s3.get_bytes("irsa.bin").unwrap(), b"irsa-payload");
    assert_eq!(
        captured_s3_sec_tok.lock().unwrap().as_deref(),
        Some("irsa-sess-1")
    );

    // 4. Test GCP GKE Workload Identity metadata fallback end-to-end
    let meta_host = base_url.strip_prefix("http://").unwrap().to_string();
    let gke_gcs = GcsFileBlobBackend::new(GcsBlobConfig {
        endpoint: base_url.clone(),
        bucket: "gcs-bucket".to_string(),
        bearer_token: String::new(),
        sa_key_file: None,
    })
    .with_gke_metadata_host(Some(meta_host));
    gke_gcs
        .put_bytes("gke.bin", b"gke-payload", "application/octet-stream")
        .expect("GKE WI GCS PUT");
    assert_eq!(gke_gcs.get_bytes("gke.bin").unwrap(), b"gke-payload");
    assert_eq!(
        captured_gcs_auth.lock().unwrap().as_deref(),
        Some("Bearer ya29.gke-wi-token")
    );

    // 5. Test Azure AKS Workload Identity end-to-end
    let aks_az = AzureFileBlobBackend::new(AzureBlobConfig {
        endpoint: base_url.clone(),
        account: "omniacct".to_string(),
        container: "az-container".to_string(),
        shared_key_base64: None,
        sas_token: None,
        bearer_token: None,
    })
    .with_aks_workload_identity(
        "client-xyz",
        "tenant-abc",
        aks_tok_path.to_string_lossy().into_owned(),
        Some(base_url.clone()),
    );
    aks_az
        .put_bytes("aks.bin", b"aks-payload", "application/octet-stream")
        .expect("AKS WI Azure PUT");
    assert_eq!(aks_az.get_bytes("aks.bin").unwrap(), b"aks-payload");
    assert_eq!(
        captured_az_auth.lock().unwrap().as_deref(),
        Some("Bearer eyJ.aks-wi-token")
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[cfg(feature = "sandbox-wasm")]
fn push_leb_u32(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

#[cfg(feature = "sandbox-wasm")]
fn push_wasm_section(wasm: &mut Vec<u8>, id: u8, payload: &[u8]) {
    wasm.push(id);
    push_leb_u32(wasm, payload.len() as u32);
    wasm.extend_from_slice(payload);
}

#[cfg(feature = "sandbox-wasm")]
fn push_wasm_str(out: &mut Vec<u8>, s: &str) {
    push_leb_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

/// Builds a minimal valid `.wasm` module implementing Omni Wasm Guest ABI v3:
/// - Optionally imports `omni::now_epoch_ms() -> i64` and invokes it (asserting > 0 via trap if 0)
/// - Exports `memory` (1 page), `omni_alloc(i32) -> i32`, and `omni_run(i32, i32) -> i64`
/// - Returns `response_json` embedded in linear memory at offset 1024 (or traps if `trap_always`).
#[cfg(feature = "sandbox-wasm")]
fn build_policy_hook_wasm(
    response_json: &str,
    import_now_epoch_ms: bool,
    trap_always: bool,
) -> Vec<u8> {
    let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];

    // Type section (id 1):
    // type 0: (i32) -> (i32)            [omni_alloc]
    // type 1: (i32, i32) -> (i64)       [omni_run]
    // type 2 (optional): () -> (i64)    [omni::now_epoch_ms]
    let mut types = Vec::new();
    push_leb_u32(&mut types, if import_now_epoch_ms { 3 } else { 2 });
    types.extend_from_slice(&[0x60, 1, 0x7F, 1, 0x7F]);
    types.extend_from_slice(&[0x60, 2, 0x7F, 0x7F, 1, 0x7E]);
    if import_now_epoch_ms {
        types.extend_from_slice(&[0x60, 0, 1, 0x7E]);
    }
    push_wasm_section(&mut wasm, 1, &types);

    // Import section (id 2)
    if import_now_epoch_ms {
        let mut imports = Vec::new();
        push_leb_u32(&mut imports, 1);
        push_wasm_str(&mut imports, "omni");
        push_wasm_str(&mut imports, "now_epoch_ms");
        imports.push(0x00); // func import
        push_leb_u32(&mut imports, 2); // type 2
        push_wasm_section(&mut wasm, 2, &imports);
    }

    let alloc_idx = if import_now_epoch_ms { 1u32 } else { 0u32 };
    let run_idx = alloc_idx + 1;

    // Function section (id 3): 2 defined functions (omni_alloc=type 0, omni_run=type 1)
    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 2);
    push_leb_u32(&mut funcs, 0);
    push_leb_u32(&mut funcs, 1);
    push_wasm_section(&mut wasm, 3, &funcs);

    // Memory section (id 5): 1 memory, min 1 page (64 KiB)
    let mut mems = Vec::new();
    push_leb_u32(&mut mems, 1);
    mems.push(0x00);
    push_leb_u32(&mut mems, 1);
    push_wasm_section(&mut wasm, 5, &mems);

    // Export section (id 7): memory, omni_alloc, omni_run
    let mut exports = Vec::new();
    push_leb_u32(&mut exports, 3);
    push_wasm_str(&mut exports, "memory");
    exports.push(0x02);
    push_leb_u32(&mut exports, 0);
    push_wasm_str(&mut exports, "omni_alloc");
    exports.push(0x00);
    push_leb_u32(&mut exports, alloc_idx);
    push_wasm_str(&mut exports, "omni_run");
    exports.push(0x00);
    push_leb_u32(&mut exports, run_idx);
    push_wasm_section(&mut wasm, 7, &exports);

    // Code section (id 10)
    // func omni_alloc: return constant i32 4096
    let mut alloc_body = vec![0x00]; // 0 local decls
    alloc_body.push(0x41); // i32.const
    push_leb_u32(&mut alloc_body, 4096);
    alloc_body.push(0x0B); // end

    // func omni_run:
    let mut run_body = vec![0x00]; // 0 local decls
    if trap_always {
        run_body.push(0x00); // unreachable -> trap!
    } else {
        if import_now_epoch_ms {
            // Call omni::now_epoch_ms(), verify > 1_700_000_000_000 (else trap)
            run_body.push(0x10); // call func 0
            push_leb_u32(&mut run_body, 0);
            run_body.push(0x42); // i64.const 1_700_000_000_000 (signed LEB128)
            let mut v: i64 = 1_700_000_000_000;
            loop {
                let byte = (v & 0x7F) as u8;
                v >>= 7;
                let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
                run_body.push(if done { byte } else { byte | 0x80 });
                if done {
                    break;
                }
            }
            run_body.push(0x55); // i64.gt_s
            run_body.push(0x04); // if (void)
            run_body.push(0x40);
            run_body.push(0x05); // else
            run_body.push(0x00); // unreachable (fails test if now_epoch_ms <= threshold!)
            run_body.push(0x0B); // end if
        }
        // Return packed ((1024u64 << 32) | response_json.len() as u64) as i64
        let packed: i64 = ((1024u64 << 32) | (response_json.len() as u64)) as i64;
        run_body.push(0x42); // i64.const
        let mut v = packed;
        loop {
            let byte = (v & 0x7F) as u8;
            v >>= 7;
            let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
            run_body.push(if done { byte } else { byte | 0x80 });
            if done {
                break;
            }
        }
    }
    run_body.push(0x0B); // end

    let mut code = Vec::new();
    push_leb_u32(&mut code, 2);
    push_leb_u32(&mut code, alloc_body.len() as u32);
    code.extend_from_slice(&alloc_body);
    push_leb_u32(&mut code, run_body.len() as u32);
    code.extend_from_slice(&run_body);
    push_wasm_section(&mut wasm, 10, &code);

    // Data section (id 11): place response_json at linear memory offset 1024
    let mut data = Vec::new();
    push_leb_u32(&mut data, 1);
    data.push(0x00); // active memory 0
    data.push(0x41); // i32.const 1024
    push_leb_u32(&mut data, 1024);
    data.push(0x0B);
    push_leb_u32(&mut data, response_json.len() as u32);
    data.extend_from_slice(response_json.as_bytes());
    push_wasm_section(&mut wasm, 11, &data);

    wasm
}

#[cfg(feature = "sandbox-wasm")]
#[test]
fn p2_9_wasm_abi_v3_now_epoch_ms_policy_hooks_and_rest_api() {
    use omni_mcp::data_plane::codemode::WasmSandboxExecutor;
    use omni_mcp::data_plane::{WasmHookPhase, WasmPolicyHook};
    use omni_mcp::models::{RPCRequest, UNAUTHORIZED};

    // 1. Direct Wasm ABI v3 test: omni::now_epoch_ms() returns live epoch ms > 1_700_000_000_000
    let clock_wasm = build_policy_hook_wasm(r#"{"action":"allow","clock_ok":true}"#, true, false);
    let exec = WasmSandboxExecutor::new(50_000, 4 * 1024 * 1024);
    let out = exec.execute_wasm_abi_v3_policy(&clock_wasm, &json!({"phase": "pre_tool_call"}));
    assert_eq!(out.status, "OK", "clock wasm error: {:?}", out.error);
    assert_eq!(out.result["clock_ok"].as_bool(), Some(true));

    let ctx = make_ctx("admin:adm_sec,agent:agt_sec");
    let admin_hdrs: HashMap<String, String> =
        [("authorization".to_string(), "Bearer adm_sec".to_string())]
            .into_iter()
            .collect();
    let agent_hdrs: HashMap<String, String> =
        [("authorization".to_string(), "Bearer agt_sec".to_string())]
            .into_iter()
            .collect();

    // 2. REST API RBAC check: Agent gets 403 on GET/POST /api/v1/wasm-hooks
    let (st_agt, _, _, _) = ctx.handle_http("GET", "/api/v1/wasm-hooks", &agent_hdrs, b"");
    assert_eq!(st_agt, 403);

    // 3. Register PreToolCall DENY hook via POST /api/v1/wasm-hooks (Admin)
    let deny_b64 = encode_base64_standard(&build_policy_hook_wasm(
        r#"{"action":"deny","reason":"Blocked by Wasm ABI v3 policy"}"#,
        true,
        false,
    ));
    let (st_post, _, _, body_post) = ctx.handle_http(
        "POST",
        "/api/v1/wasm-hooks",
        &admin_hdrs,
        json!({
            "id": "hook_deny_driver",
            "name": "deny-driver-dispatch",
            "phase": "pre_tool_call",
            "server_pattern": "driver*",
            "tool_pattern": "*",
            "wasm_module_base64": deny_b64.clone()
        })
        .to_string_compact()
        .as_bytes(),
    );
    assert_eq!(st_post, 200);
    let post_j = JsonValue::parse(&String::from_utf8_lossy(&body_post)).unwrap();
    assert_eq!(post_j["success"].as_bool(), Some(true));

    // GET lists the hook
    let (st_get, _, _, body_get) = ctx.handle_http("GET", "/api/v1/wasm-hooks", &admin_hdrs, b"");
    assert_eq!(st_get, 200);
    let get_j = JsonValue::parse(&String::from_utf8_lossy(&body_get)).unwrap();
    assert_eq!(get_j["hooks"].as_array().unwrap().len(), 1);

    // Calling driver-dispatch via gateway.handle_request is DENIED by PreToolCall hook
    let call_req = RPCRequest::new(
        1,
        "tools/call",
        json!({"name": "GetDriverLocation", "arguments": {"driver_id": "drv_orig"}}),
    );
    let denied_resp =
        ctx.gateway
            .handle_request("driverdispatchservice", &call_req, "agent-1", None);
    let err = denied_resp
        .error
        .expect("PreToolCall deny hook must fail call");
    assert_eq!(err.code, UNAUTHORIZED);
    assert!(err.message.contains("Blocked by Wasm ABI v3 policy"));

    // Calling via Code Mode ALSO routes through handle_tools_call and is denied!
    let cm_out = ctx.gateway.execute_codemode(
        r#"async () => { return await codemode.driverdispatchservice.GetDriverLocation({ driver_id: "drv_orig" }); }"#,
        None,
        false,
        "agent-1",
        None,
        None,
    );
    assert_ne!(cm_out.status, "OK");
    assert!(cm_out
        .error
        .as_deref()
        .unwrap_or("")
        .contains("Blocked by Wasm ABI v3 policy"));

    // Delete deny hook via DELETE /api/v1/wasm-hooks/hook_deny_driver
    let (st_del, _, _, _) = ctx.handle_http(
        "DELETE",
        "/api/v1/wasm-hooks/hook_deny_driver",
        &admin_hdrs,
        b"",
    );
    assert_eq!(st_del, 200);
    assert_eq!(ctx.registry.wasm_hooks.enabled_len(), 0);

    // 4. Register PreToolCall MUTATE + PostToolResult MUTATE hooks
    let pre_mut_b64 = encode_base64_standard(&build_policy_hook_wasm(
        r#"{"action":"mutate","arguments":{"driver_id":"drv_mutated_by_wasm","include_telemetry":true}}"#,
        false,
        false,
    ));
    let post_mut_b64 = encode_base64_standard(&build_policy_hook_wasm(
        r#"{"action":"mutate","result":{"driver_id":"drv_mutated_by_wasm","policy_audited":true}}"#,
        true,
        false,
    ));
    ctx.registry
        .wasm_hooks
        .upsert(WasmPolicyHook {
            id: "hook_pre_mut".to_string(),
            name: "pre-mutate".to_string(),
            phase: WasmHookPhase::PreToolCall,
            server_pattern: "driverdispatchservice".to_string(),
            tool_pattern: "GetDriverLocation".to_string(),
            wasm_module_base64: pre_mut_b64,
            max_fuel: 50_000,
            max_memory_bytes: 4 * 1024 * 1024,
            fail_open: false,
            enabled: true,
        })
        .unwrap();
    ctx.registry
        .wasm_hooks
        .upsert(WasmPolicyHook {
            id: "hook_post_mut".to_string(),
            name: "post-mutate".to_string(),
            phase: WasmHookPhase::PostToolResult,
            server_pattern: "driverdispatchservice".to_string(),
            tool_pattern: "GetDriverLocation".to_string(),
            wasm_module_base64: post_mut_b64,
            max_fuel: 50_000,
            max_memory_bytes: 4 * 1024 * 1024,
            fail_open: false,
            enabled: true,
        })
        .unwrap();

    let ok_resp = ctx
        .gateway
        .handle_request("driverdispatchservice", &call_req, "agent-1", None);
    assert!(
        ok_resp.error.is_none(),
        "unexpected error: {:?}",
        ok_resp.error
    );
    let res = ok_resp.result.unwrap();
    assert_eq!(
        res["structuredContent"]["policy_audited"].as_bool(),
        Some(true)
    );
    assert_eq!(
        res["structuredContent"]["driver_id"].as_str(),
        Some("drv_mutated_by_wasm")
    );

    // 5. Fail-closed vs Fail-open on trapping hook
    ctx.registry.wasm_hooks.clear();
    let trap_b64 = encode_base64_standard(&build_policy_hook_wasm("", false, true));
    ctx.registry
        .wasm_hooks
        .upsert(WasmPolicyHook {
            id: "hook_trap".to_string(),
            name: "trap-hook".to_string(),
            phase: WasmHookPhase::PreToolCall,
            server_pattern: "*".to_string(),
            tool_pattern: "*".to_string(),
            wasm_module_base64: trap_b64.clone(),
            max_fuel: 50_000,
            max_memory_bytes: 4 * 1024 * 1024,
            fail_open: false,
            enabled: true,
        })
        .unwrap();
    let closed_resp =
        ctx.gateway
            .handle_request("driverdispatchservice", &call_req, "agent-1", None);
    assert!(
        closed_resp.error.is_some(),
        "fail_open=false must deny on trap"
    );

    ctx.registry
        .wasm_hooks
        .upsert(WasmPolicyHook {
            id: "hook_trap".to_string(),
            name: "trap-hook".to_string(),
            phase: WasmHookPhase::PreToolCall,
            server_pattern: "*".to_string(),
            tool_pattern: "*".to_string(),
            wasm_module_base64: trap_b64,
            max_fuel: 50_000,
            max_memory_bytes: 4 * 1024 * 1024,
            fail_open: true,
            enabled: true,
        })
        .unwrap();
    let open_resp = ctx
        .gateway
        .handle_request("driverdispatchservice", &call_req, "agent-1", None);
    assert!(
        open_resp.error.is_none(),
        "fail_open=true must allow on trap: {:?}",
        open_resp.error
    );
}

#[cfg(not(feature = "sandbox-wasm"))]
#[test]
fn p2_9_wasm_hooks_rest_api_returns_501_when_feature_disabled() {
    let ctx = make_ctx("admin:adm_sec");
    let admin_hdrs: HashMap<String, String> =
        [("authorization".to_string(), "Bearer adm_sec".to_string())]
            .into_iter()
            .collect();
    let (st_get, _, _, _) = ctx.handle_http("GET", "/api/v1/wasm-hooks", &admin_hdrs, b"");
    let (st_post, _, _, _) = ctx.handle_http("POST", "/api/v1/wasm-hooks", &admin_hdrs, b"{}");
    let (st_del, _, _, _) = ctx.handle_http("DELETE", "/api/v1/wasm-hooks/h1", &admin_hdrs, b"");
    assert_eq!(st_get, 501);
    assert_eq!(st_post, 501);
    assert_eq!(st_del, 501);
}

/// Helper to build a POSIX USTAR tar archive from `(path, bytes)` entries.
fn build_ustar_archive(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for &(name, typeflag, data) in entries {
        let mut hdr = [0u8; 512];
        let name_b = name.as_bytes();
        hdr[..name_b.len().min(100)].copy_from_slice(&name_b[..name_b.len().min(100)]);
        hdr[100..107].copy_from_slice(b"0000644");
        hdr[108..115].copy_from_slice(b"0000000");
        hdr[116..123].copy_from_slice(b"0000000");
        let size_oct = format!("{:011o}", data.len());
        hdr[124..135].copy_from_slice(size_oct.as_bytes());
        hdr[136..147].copy_from_slice(b"00000000000");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let chksum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let chk_oct = format!("{:06o}\0 ", chksum);
        hdr[148..156].copy_from_slice(chk_oct.as_bytes());
        tar.extend_from_slice(&hdr);
        tar.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        tar.extend(std::iter::repeat(0u8).take(pad));
    }
    tar.extend(std::iter::repeat(0u8).take(1024));
    tar
}

/// Helper to wrap raw bytes in a valid RFC 1952 GZIP stream using RFC 1951 stored blocks.
fn gzip_stored_bytes(data: &[u8]) -> Vec<u8> {
    let mut gz = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF];
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[][..]]
    } else {
        data.chunks(65535).collect()
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        gz.push(if is_last { 0x01 } else { 0x00 }); // BFINAL | BTYPE=00 (stored)
        let len = chunk.len() as u16;
        let nlen = !len;
        gz.extend_from_slice(&len.to_le_bytes());
        gz.extend_from_slice(&nlen.to_le_bytes());
        gz.extend_from_slice(chunk);
    }
    let crc = omni_mcp::control_plane::crc32_ieee(data);
    gz.extend_from_slice(&crc.to_le_bytes());
    gz.extend_from_slice(&(data.len() as u32).to_le_bytes());
    gz
}

#[test]
fn p2_10_oci_v1_1_mock_registry_sync_digest_verify_traversal_guard_and_rest_api() {
    use omni_mcp::control_plane::{
        extract_tar_entries, gunzip_bytes, parse_www_authenticate_bearer, sync_skill_source,
        validate_safe_rel_path, SkillSyncSource, SkillSyncSourceKind,
    };
    use omni_mcp::server::AutoSyncScheduler;
    use std::sync::{Arc, Mutex};

    // 1. Path traversal & symlink rejection guards
    assert!(validate_safe_rel_path("../etc/passwd").is_err());
    assert!(validate_safe_rel_path("/abs/path").is_err());
    assert!(validate_safe_rel_path("a\\b\\c").is_err());
    assert!(validate_safe_rel_path("skills/../../escape").is_err());
    assert_eq!(
        validate_safe_rel_path("./oci-skill/SKILL.md").unwrap(),
        "oci-skill/SKILL.md"
    );

    let evil_traversal_tar = build_ustar_archive(&[("../escape.md", b'0', b"pwned")]);
    assert!(extract_tar_entries(&evil_traversal_tar).is_err());
    let evil_symlink_tar = build_ustar_archive(&[("link", b'2', b"")]);
    assert!(extract_tar_entries(&evil_symlink_tar).is_err());

    // 2. Parse WWW-Authenticate: Bearer
    let chal = parse_www_authenticate_bearer(
        r#"Bearer realm="https://auth.example.com/token",service="registry.example.com",scope="repository:org/skills:pull""#,
    )
    .expect("must parse Bearer challenge");
    assert_eq!(
        chal.get("realm").map(String::as_str),
        Some("https://auth.example.com/token")
    );
    assert_eq!(
        chal.get("service").map(String::as_str),
        Some("registry.example.com")
    );

    // 3. Build real .tar.gz OCI skill layer
    let skill_md = b"---\nname: OCI Synced Playbook\ndescription: Synced from OCI v1.1 registry\n---\n# OCI Playbook\n";
    let ref_md = b"Reference notes for OCI skill.\n";
    let tar_bytes = build_ustar_archive(&[
        ("oci-synced-skill/SKILL.md", b'0', skill_md),
        ("oci-synced-skill/references/guide.md", b'0', ref_md),
    ]);
    let tgz_bytes = gzip_stored_bytes(&tar_bytes);
    assert_eq!(gunzip_bytes(&tgz_bytes).unwrap(), tar_bytes);
    let layer_digest = format!("sha256:{}", sha256_hex(&tgz_bytes));

    // Spawn Blob CDN (Origin B) — verifies cross-origin 307 stripped Authorization!
    let cdn_seen_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let cdn_seen_c = cdn_seen_auth.clone();
    let tgz_for_cdn = tgz_bytes.clone();
    let cdn_url = spawn_one_shot_http_server(4, move |_m, path, hdrs, _b| {
        *cdn_seen_c.lock().unwrap() = hdrs.get("authorization").cloned();
        if path == "/cdn/good-layer" {
            (
                200,
                vec![(
                    "Content-Type".to_string(),
                    "application/octet-stream".to_string(),
                )],
                tgz_for_cdn.clone(),
            )
        } else {
            (200, Vec::new(), b"corrupted-layer-bytes".to_vec())
        }
    });

    // Spawn OCI Distribution v1.1 Registry (Origin A)
    let manifest_good = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer_digest.clone(),
                "size": tgz_bytes.len() as i64
            }
        ]
    })
    .to_string_compact()
    .into_bytes();
    let manifest_good_digest = format!("sha256:{}", sha256_hex(&manifest_good));

    let manifest_bad_digest = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                "size": 21
            }
        ]
    })
    .to_string_compact()
    .into_bytes();

    let cdn_for_reg = cdn_url.clone();
    let layer_digest_c = layer_digest.clone();
    let mg_bytes = manifest_good.clone();
    let mg_digest = manifest_good_digest.clone();
    let mb_bytes = manifest_bad_digest.clone();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let reg_port = listener.local_addr().unwrap().port();
    drop(listener);
    // Use spawn_one_shot_http_server and compute realm from Host header dynamically
    let reg_url = spawn_one_shot_http_server(12, move |_m, path, hdrs, _b| {
        let host = hdrs
            .get("host")
            .cloned()
            .unwrap_or_else(|| format!("127.0.0.1:{}", reg_port));
        if path.starts_with("/token") {
            return (
                200,
                vec![("Content-Type".to_string(), "application/json".to_string())],
                br#"{"token":"oci-bearer-tok-999"}"#.to_vec(),
            );
        }
        if path == "/v2/omni/skills/manifests/v1" {
            if hdrs.get("authorization").map(String::as_str) != Some("Bearer oci-bearer-tok-999") {
                return (
                    401,
                    vec![(
                        "WWW-Authenticate".to_string(),
                        format!(
                            "Bearer realm=\"http://{}/token\",service=\"omni-reg\",scope=\"repository:omni/skills:pull\"",
                            host
                        ),
                    )],
                    b"unauthorized".to_vec(),
                );
            }
            return (
                200,
                vec![
                    (
                        "Content-Type".to_string(),
                        "application/vnd.oci.image.manifest.v1+json".to_string(),
                    ),
                    ("Docker-Content-Digest".to_string(), mg_digest.clone()),
                ],
                mg_bytes.clone(),
            );
        }
        if path == "/v2/omni/bad/manifests/v1" {
            return (
                200,
                vec![(
                    "Docker-Content-Digest".to_string(),
                    "sha256:badmanifest".to_string(),
                )],
                mb_bytes.clone(),
            );
        }
        if path == format!("/v2/omni/skills/blobs/{}", layer_digest_c) {
            return (
                307,
                vec![(
                    "Location".to_string(),
                    format!("{}/cdn/good-layer", cdn_for_reg),
                )],
                Vec::new(),
            );
        }
        if path.starts_with("/v2/omni/bad/blobs/") {
            return (
                307,
                vec![(
                    "Location".to_string(),
                    format!("{}/cdn/bad-layer", cdn_for_reg),
                )],
                Vec::new(),
            );
        }
        (404, Vec::new(), b"not found".to_vec())
    });

    // 4. Test REST API /api/v1/skills/sources RBAC + CRUD + AutoSyncScheduler::tick
    let ctx = make_ctx("admin:adm_sec,agent:agt_sec");
    let admin_hdrs: HashMap<String, String> =
        [("authorization".to_string(), "Bearer adm_sec".to_string())]
            .into_iter()
            .collect();
    let agent_hdrs: HashMap<String, String> =
        [("authorization".to_string(), "Bearer agt_sec".to_string())]
            .into_iter()
            .collect();

    let (st_agt, _, _, _) = ctx.handle_http("GET", "/api/v1/skills/sources", &agent_hdrs, b"");
    assert_eq!(
        st_agt, 403,
        "GET /api/v1/skills/sources must require AuthRole::Admin"
    );

    let oci_ref = format!("{}/omni/skills:v1", reg_url);
    let (st_post, _, _, body_post) = ctx.handle_http(
        "POST",
        "/api/v1/skills/sources",
        &admin_hdrs,
        json!({
            "id": "oci-src-1",
            "kind": "oci",
            "url": oci_ref.clone(),
            "interval_sec": 60,
            "allow_loopback": true
        })
        .to_string_compact()
        .as_bytes(),
    );
    assert_eq!(st_post, 200);
    let post_j = JsonValue::parse(&String::from_utf8_lossy(&body_post)).unwrap();
    assert_eq!(post_j["source"]["id"].as_str(), Some("oci-src-1"));

    // Run AutoSyncScheduler::tick -> fetches 401 -> Bearer token -> manifest -> 307 CDN -> verifies digest -> ingests .tar.gz!
    let mut sched = AutoSyncScheduler::new();
    sched.tick(&ctx, 1000.0);

    let synced_skill = ctx
        .registry
        .list_skills()
        .into_iter()
        .find(|s| s.slug == "oci-synced-skill")
        .expect("OCI .tar.gz skill must be ingested into registry");
    assert_eq!(synced_skill.name, "OCI Synced Playbook");
    assert!(synced_skill
        .files
        .iter()
        .any(|f| f.path == "references/guide.md"));
    assert!(
        cdn_seen_auth.lock().unwrap().is_none(),
        "Cross-origin 307 OCI blob redirect MUST strip Authorization header"
    );

    // Second sync with identical Docker-Content-Digest skips re-ingesting
    let updated_src = ctx.skill_sync_sources.get("oci-src-1").unwrap();
    assert_eq!(
        updated_src.last_revision.as_deref(),
        Some(manifest_good_digest.as_str())
    );
    let second_outcome = sync_skill_source(&ctx, &updated_src, 1200.0).unwrap();
    assert!(second_outcome.skipped_unchanged);
    assert!(!second_outcome.changed);

    // 5. Digest mismatch MUST fail verification
    let bad_src = SkillSyncSource {
        id: "oci-src-bad".to_string(),
        kind: SkillSyncSourceKind::Oci,
        url: format!("{}/omni/bad:v1", reg_url),
        branch: None,
        subdir: None,
        slug_override: None,
        group_slug: None,
        server_scope: None,
        interval_sec: 0,
        auth_token: None,
        enabled: true,
        allow_loopback: true,
        last_revision: None,
        last_synced_at: None,
        last_error: None,
    };
    let digest_err = sync_skill_source(&ctx, &bad_src, 1300.0).unwrap_err();
    assert!(
        digest_err.contains("digest verification failed"),
        "expected digest mismatch error, got: {digest_err}"
    );

    // 6. GET & DELETE /api/v1/skills/sources
    let (st_list, _, _, body_list) =
        ctx.handle_http("GET", "/api/v1/skills/sources", &admin_hdrs, b"");
    assert_eq!(st_list, 200);
    let list_j = JsonValue::parse(&String::from_utf8_lossy(&body_list)).unwrap();
    assert_eq!(list_j["sources"].as_array().unwrap().len(), 1);

    let (st_del, _, _, _) = ctx.handle_http(
        "DELETE",
        "/api/v1/skills/sources/oci-src-1",
        &admin_hdrs,
        b"",
    );
    assert_eq!(st_del, 200);
    assert!(ctx.skill_sync_sources.list().is_empty());
}

#[test]
fn p1_5_chunked_truncation_ssrf_redirect_and_azure_sas_precedence() {
    use omni_mcp::storage::{
        decode_chunked_body, http_blob_exchange_ssrf_checked, AzureBlobConfig,
        AzureFileBlobBackend, FileBlobBackend,
    };
    use std::sync::{Arc, Mutex};

    // 1. Truncated Transfer-Encoding: chunked without terminating 0-length chunk MUST fail
    assert!(decode_chunked_body(b"5\r\nhello\r\n").is_err());
    assert_eq!(
        decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n").unwrap(),
        b"hello"
    );

    // 2. http_blob_exchange_ssrf_checked MUST block redirect to link-local metadata IP 169.254.169.254
    let redir_srv = spawn_one_shot_http_server(2, |_m, _p, _h, _b| {
        (
            307,
            vec![(
                "Location".to_string(),
                "http://169.254.169.254/latest/meta-data/iam/security-credentials/".to_string(),
            )],
            Vec::new(),
        )
    });
    let ssrf_err =
        http_blob_exchange_ssrf_checked(&format!("{}/start", redir_srv), "GET", &[], b"", 3, true)
            .unwrap_err();
    assert!(
        ssrf_err.contains("SSRF") || ssrf_err.contains("169.254.169.254"),
        "expected SSRF rejection on redirect to 169.254.169.254, got: {ssrf_err}"
    );

    // 3. AzureFileBlobBackend with explicit SAS token MUST NOT inject conflicting AKS Bearer auth
    let captured_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let cap_c = captured_auth.clone();
    let az_srv = spawn_one_shot_http_server(2, move |_m, path, hdrs, _b| {
        assert!(
            path.contains("sv=2023-11-03"),
            "expected SAS query string in path, got: {path}"
        );
        *cap_c.lock().unwrap() = hdrs.get("authorization").cloned();
        (201, Vec::new(), Vec::new())
    });
    let az_sas = AzureFileBlobBackend::new(AzureBlobConfig {
        endpoint: az_srv.clone(),
        account: "omniacct".to_string(),
        container: "blobs".to_string(),
        shared_key_base64: None,
        sas_token: Some("sv=2023-11-03&sig=test".to_string()),
        bearer_token: None,
    })
    .with_aks_workload_identity(
        "client-id",
        "tenant-id",
        "/nonexistent/aks-token-must-not-be-read",
        Some(az_srv),
    );
    az_sas
        .put_bytes("sas-test.bin", b"ok", "application/octet-stream")
        .expect("SAS PUT must succeed without reading AKS federated token");
    assert!(
        captured_auth.lock().unwrap().is_none(),
        "SAS request must not send conflicting Authorization header"
    );
}

#[cfg(feature = "sandbox-wasm")]
fn push_leb_i32(out: &mut Vec<u8>, mut val: i32) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

#[cfg(feature = "sandbox-wasm")]
fn build_call_tool_wasm_plugin(call_req_json: &str) -> Vec<u8> {
    let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    // Types: 0: (i32)->(i32) [omni_alloc], 1: (i32,i32)->(i64) [omni_run / omni::call_tool]
    let mut types = Vec::new();
    push_leb_u32(&mut types, 2);
    types.extend_from_slice(&[0x60, 1, 0x7F, 1, 0x7F]);
    types.extend_from_slice(&[0x60, 2, 0x7F, 0x7F, 1, 0x7E]);
    push_wasm_section(&mut wasm, 1, &types);

    // Import func 0: omni::call_tool(i32, i32) -> i64 (type 1)
    let mut imports = Vec::new();
    push_leb_u32(&mut imports, 1);
    push_wasm_str(&mut imports, "omni");
    push_wasm_str(&mut imports, "call_tool");
    imports.push(0x00);
    push_leb_u32(&mut imports, 1);
    push_wasm_section(&mut wasm, 2, &imports);

    // Defined funcs: func 1 = omni_alloc (type 0), func 2 = omni_run (type 1)
    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 2);
    push_leb_u32(&mut funcs, 0);
    push_leb_u32(&mut funcs, 1);
    push_wasm_section(&mut wasm, 3, &funcs);

    // Memory: 1 page (64 KiB)
    let mut mems = Vec::new();
    push_leb_u32(&mut mems, 1);
    mems.push(0x00);
    push_leb_u32(&mut mems, 1);
    push_wasm_section(&mut wasm, 5, &mems);

    // Exports: memory, omni_alloc (1), omni_run (2)
    let mut exports = Vec::new();
    push_leb_u32(&mut exports, 3);
    push_wasm_str(&mut exports, "memory");
    exports.push(0x02);
    push_leb_u32(&mut exports, 0);
    push_wasm_str(&mut exports, "omni_alloc");
    exports.push(0x00);
    push_leb_u32(&mut exports, 1);
    push_wasm_str(&mut exports, "omni_run");
    exports.push(0x00);
    push_leb_u32(&mut exports, 2);
    push_wasm_section(&mut wasm, 7, &exports);

    // Code: omni_alloc returns 4096; omni_run calls omni::call_tool(1024, call_req_json.len())
    let mut alloc_body = vec![0x00, 0x41];
    push_leb_i32(&mut alloc_body, 4096);
    alloc_body.push(0x0B);

    let mut run_body = vec![0x00, 0x41];
    push_leb_i32(&mut run_body, 1024);
    run_body.push(0x41);
    push_leb_i32(&mut run_body, call_req_json.len() as i32);
    run_body.push(0x10); // call func 0 (omni::call_tool)
    push_leb_u32(&mut run_body, 0);
    run_body.push(0x0B);

    let mut code = Vec::new();
    push_leb_u32(&mut code, 2);
    push_leb_u32(&mut code, alloc_body.len() as u32);
    code.extend_from_slice(&alloc_body);
    push_leb_u32(&mut code, run_body.len() as u32);
    code.extend_from_slice(&run_body);
    push_wasm_section(&mut wasm, 10, &code);

    // Data segment at offset 1024
    let mut data = Vec::new();
    push_leb_u32(&mut data, 1);
    data.push(0x00);
    data.push(0x41);
    push_leb_i32(&mut data, 1024);
    data.push(0x0B);
    push_leb_u32(&mut data, call_req_json.len() as u32);
    data.extend_from_slice(call_req_json.as_bytes());
    push_wasm_section(&mut wasm, 11, &data);

    wasm
}

#[cfg(feature = "sandbox-wasm")]
#[test]
fn p2_9_wasm_host_callback_governed_by_wasm_policy_hooks() {
    use omni_mcp::data_plane::{WasmHookPhase, WasmPolicyHook};
    use omni_mcp::models::RPCRequest;

    let ctx = make_ctx("admin:adm_sec");
    let admin_hdrs: HashMap<String, String> =
        [("authorization".to_string(), "Bearer adm_sec".to_string())]
            .into_iter()
            .collect();

    // Register a Wasm ABI v2 plugin tool that calls `driverdispatchservice.GetDriverLocation`
    let plugin_wasm = build_call_tool_wasm_plugin(
        r#"{"server":"driverdispatchservice","tool":"GetDriverLocation","arguments":{"driver_id":"drv_nested"}}"#,
    );
    let (st_reg, _, _, _) = ctx.handle_http(
        "POST",
        "/api/v1/wasm-tools",
        &admin_hdrs,
        json!({
            "server_name": "wasm-plugins",
            "tool_name": "nested_caller",
            "description": "Calls driverdispatchservice via omni::call_tool",
            "wasm_module_base64": encode_base64_standard(&plugin_wasm)
        })
        .to_string_compact()
        .as_bytes(),
    );
    assert_eq!(st_reg, 200);
    ctx.cache.refresh_now();

    // 1. Register PreToolCall DENY hook targeting ONLY driverdispatchservice/GetDriverLocation
    let deny_b64 = encode_base64_standard(&build_policy_hook_wasm(
        r#"{"action":"deny","reason":"Nested host callback blocked by Wasm ABI v3"}"#,
        true,
        false,
    ));
    ctx.registry
        .wasm_hooks
        .upsert(WasmPolicyHook {
            id: "hook_nested_deny".to_string(),
            name: "deny-nested".to_string(),
            phase: WasmHookPhase::PreToolCall,
            server_pattern: "driverdispatchservice".to_string(),
            tool_pattern: "GetDriverLocation".to_string(),
            wasm_module_base64: deny_b64,
            max_fuel: 50_000,
            max_memory_bytes: 4 * 1024 * 1024,
            fail_open: false,
            enabled: true,
        })
        .unwrap();

    let call_req = RPCRequest::new(
        1,
        "tools/call",
        json!({"name": "nested_caller", "arguments": {}}),
    );
    let denied_resp = ctx
        .gateway
        .handle_request("wasm-plugins", &call_req, "agent-1", None);
    let denied_res = denied_resp.result.unwrap_or_else(|| {
        panic!("outer wasm returned error: {:?}", denied_resp.error);
    });
    assert_eq!(denied_res["structuredContent"]["ok"].as_bool(), Some(false));
    assert!(
        denied_res["structuredContent"]["error"]
            .as_str()
            .unwrap_or("")
            .contains("Nested host callback blocked by Wasm ABI v3"),
        "expected nested PreToolCall deny, got: {:?}",
        denied_res
    );

    // 2. Replace with PostToolResult MUTATE hook targeting driverdispatchservice/GetDriverLocation
    ctx.registry.wasm_hooks.clear();
    let post_mut_b64 = encode_base64_standard(&build_policy_hook_wasm(
        r#"{"action":"mutate","result":{"nested_mutated":true}}"#,
        false,
        false,
    ));
    ctx.registry
        .wasm_hooks
        .upsert(WasmPolicyHook {
            id: "hook_nested_post".to_string(),
            name: "post-nested".to_string(),
            phase: WasmHookPhase::PostToolResult,
            server_pattern: "driverdispatchservice".to_string(),
            tool_pattern: "GetDriverLocation".to_string(),
            wasm_module_base64: post_mut_b64,
            max_fuel: 50_000,
            max_memory_bytes: 4 * 1024 * 1024,
            fail_open: false,
            enabled: true,
        })
        .unwrap();

    let ok_resp = ctx
        .gateway
        .handle_request("wasm-plugins", &call_req, "agent-1", None);
    let ok_res = ok_resp.result.expect("outer wasm succeeds");
    assert_eq!(
        ok_res["structuredContent"]["ok"].as_bool(),
        Some(true),
        "expected nested PostToolResult mutate ok=true, got: {:?}",
        ok_res
    );
    assert_eq!(
        ok_res["structuredContent"]["result"]["nested_mutated"].as_bool(),
        Some(true)
    );
}

#[test]
fn p2_10_real_gzip_huffman_oversubscribed_guard_pax_tar_oci_ssrf_and_live_git_sync() {
    use omni_mcp::control_plane::{
        extract_tar_entries, gunzip_bytes, sync_skill_source, SkillSyncSource, SkillSyncSourceKind,
    };
    use std::process::Command;
    use std::sync::{Arc, Mutex};

    // 1. Real RFC 1951 fixed Huffman (btype=1) with overlapping dist=1 RLE back-reference
    let fixed_gz: Vec<u8> = [
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x0a, 0xcb, 0x48, 0xcd, 0xc9, 0xc9,
        0x57, 0x28, 0xcf, 0x2f, 0xca, 0x49, 0x51, 0xc8, 0x40, 0x62, 0x3b, 0xa2, 0x01, 0x00, 0xb8,
        0x33, 0x2c, 0x17, 0x28, 0x00, 0x00, 0x00,
    ]
    .to_vec();
    assert_eq!(
        gunzip_bytes(&fixed_gz).expect("fixed Huffman btype=1 gzip must decompress"),
        b"hello world hello world AAAAAAAAAAAAAAAA"
    );

    // 2. Real gzip -9 dynamic Huffman (btype=2) containing a Python PAX tar archive with
    //    nested `skills/dynamic-gzip-skill/SKILL.md` AND a 135-char PAX path!
    let dynamic_pax_tgz_b64 = "H4sIAAAAAAACCu3XTUvDMBgH8Jz7KQKe0/dNHAgKgoo7DHfZrcTmoZb1jSZC66c33ZigMhzM1cP+v0PT5ykh0KTpE73Oi0J7qq9kmacie88boYect3x6nM/dUrGj+dY0jjet9b2NpmGwu9/mgziYXDLusxG8aSNbOzw7T0IIx049zfjddgnwe7sE+HJYAo4inbZ5Y/K6mvFnkgUf1gcXV3xxu+L2vTlD94tdV6elhqQRL0WdrgUCBAgQIDj7YAUHG/n/73qud7OQ3QNJRe1pxthT933WfOGP+s8PA5/xDvXfyQXxhDfSvF7rvQeBirQhlai8pdTUbZ9oykqqTPKXD2pD2jWdcRiMaYxp/+X8F4Rh/PX7j8LIx/lvFEVdZXYD6DabgL30RS0VRxbZ/8tiVwYAAAAAAAAAAAA43geUdZBKACgAAA==";
    let dynamic_pax_tgz = decode_base64_standard(dynamic_pax_tgz_b64).unwrap();
    let extracted_tar =
        gunzip_bytes(&dynamic_pax_tgz).expect("dynamic Huffman btype=2 gzip -9 must decompress");
    let tar_entries =
        extract_tar_entries(&extracted_tar).expect("PAX tar with 135-char path must extract");
    assert!(
        tar_entries
            .iter()
            .any(|(p, _)| p == "skills/dynamic-gzip-skill/SKILL.md"),
        "expected nested SKILL.md, got: {:?}",
        tar_entries.iter().map(|(p, _)| p).collect::<Vec<_>>()
    );
    let expected_long =
        "skills/dynamic-gzip-skill/nested_directory_segment_nested_directory_segment_nested_directory_segment_nested_directory_segment_notes.txt";
    assert!(
        tar_entries.iter().any(|(p, _)| p == expected_long),
        "PAX path= override > 100 chars must be preserved"
    );

    // 3. Crafted oversubscribed dynamic Huffman stream MUST return Err (zero panic!)
    //    BFINAL=1, BTYPE=2, HLIT=0, HDIST=0, HCLEN=0 (4 code-length codes: 16,17,18,0 all len=1 -> 4 1-bit codes = oversubscribed!)
    let mut evil_gz = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF];
    // Bits LSB-first: bfinal=1 (1b), btype=2 (2b: 0,1), hlit=0 (5b), hdist=0 (5b), hclen=0 (4b),
    // cl[0..4] = 1,1,1,1 (3b each = 12b) -> 29 bits total
    let bits: u64 =
        0b1 | (0b10 << 1) | (0b001 << 17) | (0b001 << 20) | (0b001 << 23) | (0b001 << 26);
    evil_gz.extend_from_slice(&bits.to_le_bytes()[..5]);
    evil_gz.extend_from_slice(&[0u8; 8]); // dummy crc/isize
    let oversub_err = gunzip_bytes(&evil_gz).unwrap_err();
    assert!(
        oversub_err.contains("Oversubscribed"),
        "expected oversubscribed Huffman error without panic, got: {oversub_err}"
    );

    // 4. OCI sync MUST ingest nested `skills/dynamic-gzip-skill/SKILL.md` from real gzip -9 PAX layer
    //    AND block a 307 redirect to 169.254.169.254!
    let pax_digest = format!("sha256:{}", sha256_hex(&dynamic_pax_tgz));
    let pax_manifest = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": pax_digest.clone(),
            "size": dynamic_pax_tgz.len() as i64
        }]
    })
    .to_string_compact()
    .into_bytes();
    let pax_tgz_c = dynamic_pax_tgz.clone();
    let pax_man_c = pax_manifest.clone();
    let pax_dig_c = pax_digest.clone();
    let oci_srv = spawn_one_shot_http_server(6, move |_m, path, _h, _b| {
        if path == "/v2/org/pax-skills/manifests/v1" {
            (
                200,
                vec![(
                    "Docker-Content-Digest".to_string(),
                    "sha256:paxv1".to_string(),
                )],
                pax_man_c.clone(),
            )
        } else if path == format!("/v2/org/pax-skills/blobs/{}", pax_dig_c) {
            (200, Vec::new(), pax_tgz_c.clone())
        } else if path == "/v2/org/ssrf-redir/manifests/v1" {
            (
                307,
                vec![(
                    "Location".to_string(),
                    "http://169.254.169.254/latest/meta-data/".to_string(),
                )],
                Vec::new(),
            )
        } else {
            (404, Vec::new(), Vec::new())
        }
    });

    let ctx = make_ctx("admin:adm_sec");
    let pax_src = SkillSyncSource {
        id: "oci-pax-1".to_string(),
        kind: SkillSyncSourceKind::Oci,
        url: format!("{}/org/pax-skills:v1", oci_srv),
        branch: None,
        subdir: None,
        slug_override: None,
        group_slug: None,
        server_scope: None,
        interval_sec: 0,
        auth_token: None,
        enabled: true,
        allow_loopback: true,
        last_revision: None,
        last_synced_at: None,
        last_error: None,
    };
    let pax_out = sync_skill_source(&ctx, &pax_src, 2000.0).expect("PAX gzip -9 OCI sync");
    assert_eq!(
        pax_out.skills_published,
        vec!["dynamic-gzip-skill".to_string()]
    );
    let loaded_pax = ctx
        .registry
        .list_skills()
        .into_iter()
        .find(|s| s.slug == "dynamic-gzip-skill")
        .expect("nested dynamic-gzip-skill must be stored");
    assert!(loaded_pax
        .files
        .iter()
        .any(|f| f.path.ends_with("notes.txt")));

    let ssrf_src = SkillSyncSource {
        id: "oci-ssrf-1".to_string(),
        kind: SkillSyncSourceKind::Oci,
        url: format!("{}/org/ssrf-redir:v1", oci_srv),
        branch: None,
        subdir: None,
        slug_override: None,
        group_slug: None,
        server_scope: None,
        interval_sec: 0,
        auth_token: None,
        enabled: true,
        allow_loopback: true,
        last_revision: None,
        last_synced_at: None,
        last_error: None,
    };
    let oci_ssrf_err = sync_skill_source(&ctx, &ssrf_src, 2100.0).unwrap_err();
    assert!(
        oci_ssrf_err.contains("SSRF") || oci_ssrf_err.contains("169.254.169.254"),
        "expected OCI redirect SSRF rejection, got: {oci_ssrf_err}"
    );

    // 5. End-to-end live `sync_git_source` over local Git dumb HTTP server (verifies auth_token,
    //    HEAD diff skip, and update on second commit!)
    if Command::new("git").arg("--version").output().is_ok() {
        let tmp = std::env::temp_dir().join(format!(
            "omni-git-sync-e2e-{}",
            omni_mcp::models::generate_ulid()
        ));
        let work_repo = tmp.join("work");
        std::fs::create_dir_all(work_repo.join("playbooks/git-e2e-skill")).unwrap();
        std::fs::write(
            work_repo.join("playbooks/git-e2e-skill/SKILL.md"),
            "---\nname: Git Synced Skill v1\ndescription: Cloned over HTTP\n---\n# V1\n",
        )
        .unwrap();

        let run_git = |cwd: &std::path::Path, args: &[&str]| {
            let out = Command::new("git")
                .current_dir(cwd)
                .env("GIT_AUTHOR_NAME", "Omni Test")
                .env("GIT_AUTHOR_EMAIL", "test@omni.local")
                .env("GIT_COMMITTER_NAME", "Omni Test")
                .env("GIT_COMMITTER_EMAIL", "test@omni.local")
                .args(args)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&work_repo, &["init", "-b", "main"]);
        run_git(&work_repo, &["add", "."]);
        run_git(&work_repo, &["commit", "-m", "v1"]);
        let git_dir = work_repo.join(".git");
        run_git(&work_repo, &["update-server-info"]);

        let git_seen_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let auth_c = git_seen_auth.clone();
        let bare_c = git_dir.clone();
        let git_http_url = spawn_one_shot_http_server(40, move |method, path, hdrs, body| {
            if let Some(a) = hdrs.get("authorization") {
                *auth_c.lock().unwrap() = Some(a.clone());
            }
            if method == "GET" && path == "/skills.git/info/refs?service=git-upload-pack" {
                let out = Command::new("git")
                    .args(["upload-pack", "--stateless-rpc", "--advertise-refs"])
                    .arg(&bare_c)
                    .output()
                    .expect("git upload-pack advertise-refs");
                let mut resp = b"001e# service=git-upload-pack\n0000".to_vec();
                resp.extend_from_slice(&out.stdout);
                return (
                    200,
                    vec![(
                        "Content-Type".to_string(),
                        "application/x-git-upload-pack-advertisement".to_string(),
                    )],
                    resp,
                );
            }
            if method == "POST" && path == "/skills.git/git-upload-pack" {
                use std::io::Write;
                let mut child = Command::new("git")
                    .args(["upload-pack", "--stateless-rpc"])
                    .arg(&bare_c)
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .expect("spawn git upload-pack");
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(body);
                }
                let out = child.wait_with_output().expect("git upload-pack output");
                return (
                    200,
                    vec![(
                        "Content-Type".to_string(),
                        "application/x-git-upload-pack-result".to_string(),
                    )],
                    out.stdout,
                );
            }
            (404, Vec::new(), b"not found".to_vec())
        });

        let mut git_cfg = OmniConfig::from_env();
        git_cfg.data_dir = tmp.join("data").to_string_lossy().into_owned();
        git_cfg.auth_secret = "admin:adm_sec".to_string();
        let git_ctx = ProductionGatewayContext::new(Some(git_cfg));

        let git_src = SkillSyncSource {
            id: "git-e2e-src".to_string(),
            kind: SkillSyncSourceKind::Git,
            url: format!("{}/skills.git", git_http_url),
            branch: Some("main".to_string()),
            subdir: Some("playbooks".to_string()),
            slug_override: None,
            group_slug: None,
            server_scope: None,
            interval_sec: 0,
            auth_token: Some("git-secret-pat-123".to_string()),
            enabled: true,
            allow_loopback: true,
            last_revision: None,
            last_synced_at: None,
            last_error: None,
        };
        git_ctx.skill_sync_sources.upsert(git_src.clone()).unwrap();

        // First sync: clones & ingests v1
        let out1 = sync_skill_source(&git_ctx, &git_src, 3000.0).expect("first git sync");
        assert!(out1.changed);
        assert_eq!(out1.skills_published, vec!["git-e2e-skill".to_string()]);
        assert_eq!(
            git_seen_auth.lock().unwrap().as_deref(),
            Some("Bearer git-secret-pat-123"),
            "sync_git_source must send auth_token via http.extraHeader"
        );
        let sk1 = git_ctx
            .registry
            .list_skills()
            .into_iter()
            .find(|s| s.slug == "git-e2e-skill")
            .unwrap();
        assert_eq!(sk1.name, "Git Synced Skill v1");

        // Second sync with same HEAD skips re-ingest
        let src_after_1 = git_ctx.skill_sync_sources.get("git-e2e-src").unwrap();
        let out2 = sync_skill_source(&git_ctx, &src_after_1, 3100.0).expect("second git sync");
        assert!(out2.skipped_unchanged);
        assert!(!out2.changed);

        // Commit v2 and update-server-info -> third sync fetches & updates skill!
        std::fs::write(
            work_repo.join("playbooks/git-e2e-skill/SKILL.md"),
            "---\nname: Git Synced Skill v2\ndescription: Updated over HTTP\n---\n# V2\n",
        )
        .unwrap();
        run_git(&work_repo, &["add", "."]);
        run_git(&work_repo, &["commit", "-m", "v2"]);
        run_git(&work_repo, &["update-server-info"]);

        let out3 = sync_skill_source(&git_ctx, &src_after_1, 3200.0).expect("third git sync");
        assert!(out3.changed);
        assert_ne!(out3.revision, out1.revision);
        let sk2 = git_ctx
            .registry
            .list_skills()
            .into_iter()
            .find(|s| s.slug == "git-e2e-skill")
            .unwrap();
        assert_eq!(sk2.name, "Git Synced Skill v2");

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
