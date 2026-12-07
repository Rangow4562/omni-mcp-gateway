//! Integration tests for `omni-virtiofs` vhost-user control protocol and FUSE-over-virtiofs dispatch.

use omni_vfs::backend::{
    BoxFuture, CatalogSnapshot, ResourcePayload, SkillEntry, ToolCallRequest, VfsBackend,
};
use omni_vfs::json;
use omni_vfs::{FileKind, ToolOutput, ToolStatus, Vfs, ROOT};
use omni_virtiofs::{
    handle_vhost_user_control, VhostUserMsgHeader, VirtioFsDispatcher, VirtioFsOptions,
    VHOST_USER_GET_FEATURES, VHOST_USER_GET_PROTOCOL_FEATURES, VHOST_USER_GET_QUEUE_NUM,
    VIRTIOFS_PROTOCOL_FEATURES, VIRTIOFS_SUPPORTED_FEATURES,
};
use std::path::Path;
use std::sync::Arc;

struct MockBackend;

impl VfsBackend for MockBackend {
    fn server_name(&self) -> &str {
        "virtio-mock"
    }

    fn discover_catalog(&self) -> BoxFuture<'_, Result<CatalogSnapshot, String>> {
        Box::pin(async {
            Ok(CatalogSnapshot {
                tools: vec![json!({
                    "name": "ping",
                    "description": "Ping tool",
                    "inputSchema": { "type": "object", "properties": {} }
                })],
                resources: vec![json!({
                    "uri": "doc://readme.txt",
                    "name": "readme.txt",
                    "mimeType": "text/plain",
                    "size": 11
                })],
                skills: vec![SkillEntry {
                    uri: "skill://demo/SKILL.md".to_string(),
                    frontmatter: Some(json!({"name": "Demo", "description": "Demo skill"})),
                    resources: vec![json!({
                        "uri": "skill://demo/SKILL.md",
                        "name": "SKILL.md",
                        "mimeType": "text/markdown",
                        "size": 7
                    })],
                }],
            })
        })
    }

    fn read_resource<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<ResourcePayload, String>> {
        let uri = uri.to_string();
        Box::pin(async move {
            match uri.as_str() {
                "doc://readme.txt" => Ok(ResourcePayload {
                    bytes: b"hello world".to_vec(),
                    mime: Some("text/plain".to_string()),
                    ttl: None,
                }),
                "skill://demo/SKILL.md" => Ok(ResourcePayload {
                    bytes: b"# Demo\n".to_vec(),
                    mime: Some("text/markdown".to_string()),
                    ttl: None,
                }),
                other => Err(format!("not found: {other}")),
            }
        })
    }

    fn call_tool(&self, _req: ToolCallRequest) -> BoxFuture<'_, Result<ToolOutput, String>> {
        Box::pin(async {
            Ok(ToolOutput {
                bytes: b"{\"ok\":true}".to_vec(),
                status: ToolStatus::Json,
            })
        })
    }
}

#[test]
fn vhost_user_control_feature_negotiation_roundtrip() {
    let hdr = VhostUserMsgHeader::new(VHOST_USER_GET_FEATURES, false, 0);
    let encoded = hdr.to_le_bytes();
    assert_eq!(VhostUserMsgHeader::from_le_bytes(&encoded), hdr);

    let (reply_hdr, body) = handle_vhost_user_control(hdr, &[]).expect("reply expected");
    assert_eq!(reply_hdr.request, VHOST_USER_GET_FEATURES);
    assert_eq!(
        u64::from_le_bytes(body.try_into().unwrap()),
        VIRTIOFS_SUPPORTED_FEATURES
    );

    let (pf_hdr, pf_body) = handle_vhost_user_control(
        VhostUserMsgHeader::new(VHOST_USER_GET_PROTOCOL_FEATURES, false, 0),
        &[],
    )
    .expect("protocol features reply");
    assert_eq!(pf_hdr.request, VHOST_USER_GET_PROTOCOL_FEATURES);
    assert_eq!(
        u64::from_le_bytes(pf_body.try_into().unwrap()),
        VIRTIOFS_PROTOCOL_FEATURES
    );

    let (_, q_body) = handle_vhost_user_control(
        VhostUserMsgHeader::new(VHOST_USER_GET_QUEUE_NUM, false, 0),
        &[],
    )
    .expect("queue num reply");
    assert_eq!(u64::from_le_bytes(q_body.try_into().unwrap()), 2);
}

#[tokio::test]
async fn virtiofs_dispatcher_serves_lookup_readdir_open_read_and_xattr() {
    let opts = VirtioFsOptions::new("/tmp/omni-virtiofs-test.sock");
    let vfs = Vfs::mount(
        vec![Arc::new(MockBackend)],
        Path::new("/usr/bin/omni-fs-helper"),
        Some(opts.open_limits()),
    )
    .await
    .expect("mount vfs");
    let disp = VirtioFsDispatcher::new(vfs);

    let root_entries = disp.readdir_names(ROOT).expect("readdir root");
    let names: Vec<&str> = root_entries.iter().map(|(n, _, _)| n.as_str()).collect();
    assert!(names.contains(&"tools"));
    assert!(names.contains(&"resources"));
    assert!(names.contains(&"skills"));
    assert!(names.contains(&"search"));

    let skills_dir = disp.lookup(ROOT, "skills").expect("lookup skills");
    assert_eq!(skills_dir.kind, FileKind::Directory);
    let demo_dir = disp.lookup(skills_dir.ino, "demo").expect("lookup demo");
    let skill_md = disp
        .lookup(demo_dir.ino, "SKILL.md")
        .expect("lookup SKILL.md");
    assert_eq!(skill_md.kind, FileKind::File);

    let bytes = disp
        .open_and_read(skill_md.ino)
        .await
        .expect("read SKILL.md");
    assert_eq!(bytes, b"# Demo\n");

    let uri_attr = disp
        .getxattr(skill_md.ino, "user.mcp.uri")
        .expect("getxattr uri");
    assert_eq!(uri_attr, b"skill://demo/SKILL.md");
}
