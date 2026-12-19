//! Live PostgreSQL 16 Integration Tests (`v7.5.0`, P2-12).
//!
//! Marked `#[ignore]` for normal local `cargo test` runs and executed automatically in CI
//! (`postgres-live` job in `.github/workflows/rust.yml`) against a real `postgres:16-alpine`
//! instance via:
//! `cargo test --features "storage-postgres,tls-rustls" --test postgres_live_tests -- --ignored`

#![cfg(feature = "storage-postgres")]

use omni_mcp::control_plane::MCPRegistry;
use omni_mcp::json;
use omni_mcp::models::{
    decode_base64_standard, generate_ulid, McpTaskRecord, McpTaskStatus, OAuthTokenRecord,
    ProtocolType, ServerRecord, SkillFileEntry, SkillRecord, ToolRecord, ToolStatus,
};
use omni_mcp::storage::{
    FileBlobBackend, PostgresFileBlobBackend, PostgresRegistryBackend, RegistryStorageBackend,
};
use std::sync::Arc;

fn live_dsn() -> String {
    std::env::var("OMNI_DATABASE_URL").unwrap_or_else(|_| {
        "postgres://omni:omni@127.0.0.1:5432/omni_ci?sslmode=disable".to_string()
    })
}

#[test]
#[ignore = "Requires live PostgreSQL instance (set OMNI_DATABASE_URL)"]
fn pg_live_schema_bootstrap_and_full_crud() {
    let dsn = live_dsn();
    let pg = Arc::new(
        PostgresRegistryBackend::connect(dsn.clone())
            .expect("PostgresRegistryBackend::connect must bootstrap schema against live Postgres"),
    );

    // 1. Server + Tool CRUD
    let srv_name = format!("pg-live-srv-{}", generate_ulid());
    let mut srv = ServerRecord::new(
        &srv_name,
        "PG Live Service",
        "Integration test virtual MCP server",
        "ci-platform",
    );
    srv.protocol = ProtocolType::Http;
    srv.status = ToolStatus::Enabled;
    let mut tool = ToolRecord::new(
        "ping_pg",
        "Live Postgres CRUD ping tool",
        json!({"type": "object", "properties": {"echo": {"type": "string"}}}),
    );
    tool.status = ToolStatus::Enabled;
    srv.add_tool(tool);

    pg.save_server(&srv);
    let loaded_srvs = pg.load_all_servers();
    let found_srv = loaded_srvs
        .iter()
        .find(|s| s.name == srv_name)
        .expect("saved server must persist in omni_servers");
    assert!(found_srv.tools.contains_key("ping_pg"));

    let deleted_srv = pg.delete_server(&srv_name);
    assert!(deleted_srv.is_some());
    assert!(
        !pg.load_all_servers().iter().any(|s| s.name == srv_name),
        "deleted server must be removed from omni_servers"
    );

    // 2. Binary SkillRecord CRUD (SEP-2640 + P1-8)
    let skill_slug = format!("pg-bin-skill-{}", generate_ulid());
    let png_bytes: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xFF];
    let mut skill = SkillRecord {
        slug: skill_slug.clone(),
        name: "PG Binary Skill".to_string(),
        description: "Verifies binary skill attachment persistence in Postgres".to_string(),
        version: String::new(),
        group_slug: None,
        server_scope: None,
        auto_generated: false,
        files: vec![
            SkillFileEntry::new(
                "SKILL.md",
                "text/markdown",
                "---\nname: PG Binary Skill\ndescription: Binary test\n---\n# Body\n",
            ),
            SkillFileEntry::new_binary("assets/icon.png", "image/png", &png_bytes),
        ],
        manifest_sha256: String::new(),
        updated_at: 1_700_000_000.0,
    };
    skill.validate().expect("skill must validate");
    pg.save_skill(&skill);

    let loaded_skill = pg
        .load_all_skills()
        .into_iter()
        .find(|s| s.slug == skill_slug)
        .expect("binary skill must load from omni_skills");
    let bin_file = loaded_skill
        .files
        .iter()
        .find(|f| f.path == "assets/icon.png")
        .expect("binary attachment must be preserved");
    assert!(bin_file.is_binary);
    assert_eq!(bin_file.mime_type, "image/png");
    assert_eq!(
        decode_base64_standard(&bin_file.content).expect("valid base64"),
        png_bytes
    );
    assert!(pg.delete_skill(&skill_slug).is_some());

    // 3. Chunked PostgresFileBlobBackend (> 256 KiB multi-chunk roundtrip)
    let registry = MCPRegistry::with_backend(pg.clone() as Arc<dyn RegistryStorageBackend>);
    let blob_be = PostgresFileBlobBackend::new(registry);
    let blob_key = format!("pg-chunk-{}.blob", generate_ulid());
    let mut payload = vec![0u8; 600 * 1024]; // 600 KiB -> 3 chunks
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i.wrapping_mul(31) & 0xFF) as u8;
    }
    blob_be
        .put_bytes(&blob_key, &payload, "application/octet-stream")
        .expect("multi-chunk put_bytes must succeed");
    let fetched = blob_be
        .get_bytes(&blob_key)
        .expect("multi-chunk get_bytes must succeed");
    assert_eq!(fetched, payload);
    let range = blob_be
        .get_range(&blob_key, 260 * 1024, 1024)
        .expect("get_range across chunk boundary must succeed");
    assert_eq!(range, &payload[260 * 1024..260 * 1024 + 1024]);
    blob_be
        .delete(&blob_key)
        .expect("delete blob chunks must succeed");

    // 4. McpTaskRecord persistence & CAS update
    let task_id = format!("task_pg_{}", generate_ulid());
    let mut task = McpTaskRecord::new(
        task_id.clone(),
        "ci-pod-1".to_string(),
        "ci-agent",
        None,
        Some("driver-dispatch".to_string()),
        600,
    );
    pg.save_mcp_task(&task);
    let fetched_task = pg
        .get_mcp_task(&task_id)
        .expect("saved McpTaskRecord must be readable");
    assert_eq!(fetched_task.status, McpTaskStatus::Working);

    task.status = McpTaskStatus::Completed;
    task.result_payload = Some(json!({"ok": true}));
    let updated_task = pg
        .update_mcp_task_cas(&task_id, McpTaskStatus::Working, &task)
        .expect("CAS transition Working -> Completed must succeed");
    assert_eq!(updated_task.status, McpTaskStatus::Completed);

    // 5. OAuthTokenRecord persistence & deletion
    let oauth_srv = format!("pg-oauth-srv-{}", generate_ulid());
    let tok_rec = OAuthTokenRecord {
        server_name: oauth_srv.clone(),
        sealed_envelope_hex: "deadbeef0102030405060708090a0b0c".to_string(),
        updated_at: 1_700_000_000.0,
    };
    pg.save_oauth_token(&tok_rec);
    let loaded_tok = pg
        .get_oauth_token(&oauth_srv)
        .expect("saved OAuthTokenRecord must persist");
    assert_eq!(loaded_tok.sealed_envelope_hex, tok_rec.sealed_envelope_hex);
    assert!(pg.delete_oauth_token(&oauth_srv).is_some());
    assert!(pg.get_oauth_token(&oauth_srv).is_none());
}
