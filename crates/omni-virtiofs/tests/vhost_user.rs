//! Integration tests for `omni-virtiofs` vhost-user control protocol, `REPLY_ACK`,
//! portable `fuse_wire` dispatch, and Linux `memfd_create` + `eventfd` + `SCM_RIGHTS`
//! split-virtqueue end-to-end execution.

use omni_vfs::backend::{
    BoxFuture, CatalogSnapshot, ResourcePayload, SkillEntry, ToolCallRequest, VfsBackend,
};
use omni_vfs::json;
use omni_vfs::{FileKind, ToolOutput, ToolStatus, Vfs, ROOT};
use omni_vfs_ioctl::fuse_wire::{
    encode_fuse_request, FuseOutHeader, EROFS, FUSE_INIT, FUSE_LOOKUP, FUSE_OPEN,
    FUSE_OUT_HEADER_LEN, FUSE_READ, FUSE_RELEASE, FUSE_WRITE,
};
use omni_virtiofs::{
    handle_vhost_user_control, VhostUserMsgHeader, VirtioFsDispatcher, VirtioFsOptions,
    VHOST_USER_GET_FEATURES, VHOST_USER_GET_PROTOCOL_FEATURES, VHOST_USER_GET_QUEUE_NUM,
    VHOST_USER_GET_VRING_BASE, VHOST_USER_NEED_REPLY_MASK, VHOST_USER_REPLY_MASK,
    VHOST_USER_RESET_OWNER, VHOST_USER_SET_FEATURES, VHOST_USER_SET_MEM_TABLE,
    VHOST_USER_SET_OWNER, VHOST_USER_SET_PROTOCOL_FEATURES, VHOST_USER_SET_VRING_ADDR,
    VHOST_USER_SET_VRING_BASE, VHOST_USER_SET_VRING_CALL, VHOST_USER_SET_VRING_ENABLE,
    VHOST_USER_SET_VRING_ERR, VHOST_USER_SET_VRING_KICK, VHOST_USER_SET_VRING_NUM,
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

    let (base_hdr, base_body) = handle_vhost_user_control(
        VhostUserMsgHeader::new(VHOST_USER_GET_VRING_BASE, false, 8),
        &[1, 0, 0, 0, 0, 0, 0, 0],
    )
    .expect("vring base reply");
    assert_eq!(base_hdr.request, VHOST_USER_GET_VRING_BASE);
    assert_eq!(u32::from_le_bytes(base_body[0..4].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(base_body[4..8].try_into().unwrap()), 0);
}

#[test]
fn vhost_user_honors_need_reply_mask_for_all_set_messages() {
    let set_ops = [
        VHOST_USER_SET_FEATURES,
        VHOST_USER_SET_OWNER,
        VHOST_USER_RESET_OWNER,
        VHOST_USER_SET_MEM_TABLE,
        VHOST_USER_SET_VRING_NUM,
        VHOST_USER_SET_VRING_ADDR,
        VHOST_USER_SET_VRING_BASE,
        VHOST_USER_SET_VRING_KICK,
        VHOST_USER_SET_VRING_CALL,
        VHOST_USER_SET_VRING_ERR,
        VHOST_USER_SET_PROTOCOL_FEATURES,
        VHOST_USER_SET_VRING_ENABLE,
    ];
    for op in set_ops {
        // Without NEED_REPLY_MASK -> None (no unsolicited reply).
        let no_reply = VhostUserMsgHeader::new(op, false, 8);
        assert!(!no_reply.needs_reply());
        assert!(
            handle_vhost_user_control(no_reply, &[0u8; 8]).is_none(),
            "op {op} without NEED_REPLY_MASK must not send unsolicited reply"
        );

        // With NEED_REPLY_MASK (0x8) -> MUST send 0u64 REPLY_ACK!
        let need_reply = VhostUserMsgHeader::new(op, false, 8).with_need_reply();
        assert_eq!(
            need_reply.flags & VHOST_USER_NEED_REPLY_MASK,
            VHOST_USER_NEED_REPLY_MASK
        );
        let (ack_hdr, ack_body) = handle_vhost_user_control(need_reply, &[0u8; 8])
            .unwrap_or_else(|| panic!("op {op} with NEED_REPLY_MASK must send REPLY_ACK"));
        assert_eq!(ack_hdr.request, op);
        assert_eq!(ack_hdr.flags & VHOST_USER_REPLY_MASK, VHOST_USER_REPLY_MASK);
        assert_eq!(ack_hdr.size, 8);
        assert_eq!(u64::from_le_bytes(ack_body.try_into().unwrap()), 0);
    }

    // Unknown request with NEED_REPLY_MASK returns non-zero error ACK (1u64) instead of hanging.
    let unknown = VhostUserMsgHeader::new(999, false, 0).with_need_reply();
    let (_, err_body) = handle_vhost_user_control(unknown, &[]).expect("error ack");
    assert_eq!(u64::from_le_bytes(err_body.try_into().unwrap()), 1);
}

#[tokio::test]
async fn virtiofs_dispatcher_serves_lookup_readdir_open_read_xattr_and_fuse_wire() {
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

    // Portable FUSE 7.31 wire dispatch over VirtioFsDispatcher
    let mut init_in = Vec::new();
    init_in.extend_from_slice(&7u32.to_le_bytes());
    init_in.extend_from_slice(&31u32.to_le_bytes());
    init_in.extend_from_slice(&(64 * 1024u32).to_le_bytes());
    init_in.extend_from_slice(&0u32.to_le_bytes());
    let init_r = disp
        .dispatch_fuse_frame(&encode_fuse_request(FUSE_INIT, 1, 0, &init_in))
        .await
        .expect("init reply");
    assert_eq!(FuseOutHeader::from_le_bytes(&init_r).unwrap().error, 0);

    let lk_r = disp
        .dispatch_fuse_frame(&encode_fuse_request(FUSE_LOOKUP, 2, ROOT, b"skills\0"))
        .await
        .expect("lookup skills");
    assert_eq!(FuseOutHeader::from_le_bytes(&lk_r).unwrap().error, 0);

    let open_r = disp
        .dispatch_fuse_frame(&encode_fuse_request(FUSE_OPEN, 3, skill_md.ino, &[0u8; 8]))
        .await
        .expect("open skill_md");
    assert_eq!(FuseOutHeader::from_le_bytes(&open_r).unwrap().error, 0);
    let fh = u64::from_le_bytes(
        open_r[FUSE_OUT_HEADER_LEN..FUSE_OUT_HEADER_LEN + 8]
            .try_into()
            .unwrap(),
    );

    let mut read_in = vec![0u8; 40];
    read_in[0..8].copy_from_slice(&fh.to_le_bytes());
    read_in[16..20].copy_from_slice(&64u32.to_le_bytes());
    let read_r = disp
        .dispatch_fuse_frame(&encode_fuse_request(FUSE_READ, 4, skill_md.ino, &read_in))
        .await
        .expect("read skill_md");
    assert_eq!(&read_r[FUSE_OUT_HEADER_LEN..], b"# Demo\n");

    let rel_r = disp
        .dispatch_fuse_frame(&encode_fuse_request(
            FUSE_RELEASE,
            5,
            skill_md.ino,
            &fh.to_le_bytes(),
        ))
        .await
        .expect("release");
    assert_eq!(FuseOutHeader::from_le_bytes(&rel_r).unwrap().error, 0);

    // Mutating FUSE_WRITE strictly returns -EROFS
    let write_r = disp
        .dispatch_fuse_frame(&encode_fuse_request(FUSE_WRITE, 6, skill_md.ino, &[]))
        .await
        .expect("write erofs");
    assert_eq!(
        FuseOutHeader::from_le_bytes(&write_r).unwrap().error,
        -EROFS
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_vhost_user_memfd_eventfd_scm_rights_split_virtqueue_e2e() {
    use omni_virtiofs::{serve_vhost_user_until, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
    use std::ffi::CString;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::atomic::{AtomicU16, Ordering};
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixStream;

    #[allow(clippy::useless_conversion)]
    fn send_msg_with_fds(sock_fd: RawFd, hdr: VhostUserMsgHeader, payload: &[u8], fds: &[RawFd]) {
        let mut buf = Vec::with_capacity(VhostUserMsgHeader::LEN + payload.len());
        buf.extend_from_slice(&hdr.to_le_bytes());
        buf.extend_from_slice(payload);

        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1usize.try_into().unwrap();

        let mut cmsg_buf = Vec::new();
        if !fds.is_empty() {
            let fds_bytes = std::mem::size_of_val(fds);
            let space = unsafe { libc::CMSG_SPACE(fds_bytes as u32) as usize };
            cmsg_buf.resize(space, 0);
            msg.msg_control = cmsg_buf.as_mut_ptr().cast();
            msg.msg_controllen = space.try_into().unwrap();
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = (libc::CMSG_LEN(fds_bytes as u32) as usize)
                    .try_into()
                    .unwrap();
                std::ptr::copy_nonoverlapping(
                    fds.as_ptr().cast::<u8>(),
                    libc::CMSG_DATA(cmsg),
                    fds_bytes,
                );
            }
        }
        let sent = unsafe { libc::sendmsg(sock_fd, &msg, 0) };
        assert_eq!(
            sent as usize,
            buf.len(),
            "sendmsg failed: {}",
            std::io::Error::last_os_error()
        );
    }

    async fn read_reply(stream: &mut UnixStream) -> (VhostUserMsgHeader, Vec<u8>) {
        let mut hdr_buf = [0u8; VhostUserMsgHeader::LEN];
        stream
            .read_exact(&mut hdr_buf)
            .await
            .expect("read reply hdr");
        let hdr = VhostUserMsgHeader::from_le_bytes(&hdr_buf);
        let mut body = vec![0u8; hdr.size as usize];
        if !body.is_empty() {
            stream.read_exact(&mut body).await.expect("read reply body");
        }
        (hdr, body)
    }

    let sock_path = std::env::temp_dir().join(format!(
        "omni-virtiofs-e2e-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let opts = VirtioFsOptions::new(&sock_path);
    let vfs = Vfs::mount(
        vec![Arc::new(MockBackend)],
        Path::new("/usr/bin/omni-fs-helper"),
        Some(opts.open_limits()),
    )
    .await
    .expect("mount vfs");

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server_task = tokio::spawn(serve_vhost_user_until(vfs.clone(), opts, shutdown_rx));

    // Wait briefly for UnixListener::bind
    let mut stream = loop {
        match UnixStream::connect(&sock_path).await {
            Ok(s) => break s,
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    };
    let sock_fd = stream.as_raw_fd();

    // Create 64 KiB guest shared RAM via memfd_create + mmap
    let mem_size: usize = 64 * 1024;
    let name = CString::new("omni-virtiofs-guest-ram").unwrap();
    let mem_raw = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    assert!(mem_raw >= 0, "memfd_create failed");
    let mem_fd = unsafe { OwnedFd::from_raw_fd(mem_raw) };
    assert_eq!(
        unsafe { libc::ftruncate(mem_fd.as_raw_fd(), mem_size as libc::off_t) },
        0
    );
    let ram_ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            mem_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            mem_fd.as_raw_fd(),
            0,
        )
    };
    assert_ne!(ram_ptr, libc::MAP_FAILED);
    let ram = ram_ptr.cast::<u8>();

    // Create kick & call eventfds
    let kick_raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    let call_raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    assert!(kick_raw >= 0 && call_raw >= 0);
    let kick_fd = unsafe { OwnedFd::from_raw_fd(kick_raw) };
    let call_fd = unsafe { OwnedFd::from_raw_fd(call_raw) };

    // 1. Handshake with REPLY_ACK
    send_msg_with_fds(
        sock_fd,
        VhostUserMsgHeader::new(VHOST_USER_GET_FEATURES, false, 0),
        &[],
        &[],
    );
    let (_, feats) = read_reply(&mut stream).await;
    assert_eq!(
        u64::from_le_bytes(feats.try_into().unwrap()),
        VIRTIOFS_SUPPORTED_FEATURES
    );

    send_msg_with_fds(
        sock_fd,
        VhostUserMsgHeader::new(VHOST_USER_SET_FEATURES, false, 8).with_need_reply(),
        &VIRTIOFS_SUPPORTED_FEATURES.to_le_bytes(),
        &[],
    );
    let (_, ack) = read_reply(&mut stream).await;
    assert_eq!(u64::from_le_bytes(ack.try_into().unwrap()), 0);

    send_msg_with_fds(
        sock_fd,
        VhostUserMsgHeader::new(VHOST_USER_SET_PROTOCOL_FEATURES, false, 8).with_need_reply(),
        &VIRTIOFS_PROTOCOL_FEATURES.to_le_bytes(),
        &[],
    );
    let (_, ack) = read_reply(&mut stream).await;
    assert_eq!(u64::from_le_bytes(ack.try_into().unwrap()), 0);

    send_msg_with_fds(
        sock_fd,
        VhostUserMsgHeader::new(VHOST_USER_SET_OWNER, false, 0).with_need_reply(),
        &[],
        &[],
    );
    let (_, ack) = read_reply(&mut stream).await;
    assert_eq!(u64::from_le_bytes(ack.try_into().unwrap()), 0);

    // 2. SET_MEM_TABLE (1 region: GPA=0x10000, HVA=0x20000, size=64 KiB, mmap_offset=0)
    let guest_base: u64 = 0x10000;
    let user_base: u64 = 0x20000;
    let mut mem_payload = Vec::new();
    mem_payload.extend_from_slice(&1u32.to_le_bytes()); // nregions
    mem_payload.extend_from_slice(&0u32.to_le_bytes()); // padding
    mem_payload.extend_from_slice(&guest_base.to_le_bytes());
    mem_payload.extend_from_slice(&(mem_size as u64).to_le_bytes());
    mem_payload.extend_from_slice(&user_base.to_le_bytes());
    mem_payload.extend_from_slice(&0u64.to_le_bytes());
    send_msg_with_fds(
        sock_fd,
        VhostUserMsgHeader::new(VHOST_USER_SET_MEM_TABLE, false, mem_payload.len() as u32)
            .with_need_reply(),
        &mem_payload,
        &[mem_fd.as_raw_fd()],
    );
    let (_, ack) = read_reply(&mut stream).await;
    assert_eq!(u64::from_le_bytes(ack.try_into().unwrap()), 0);

    // Layout inside 64 KiB RAM for queue 1 (request queue, size = 16):
    //   0x0000: desc table (16 * 16 = 256 bytes)
    //   0x0200: avail ring (6 + 16 * 2 = 38 bytes)
    //   0x0400: used ring  (6 + 16 * 8 = 134 bytes)
    //   0x1000: FUSE request buffer (4096 bytes)
    //   0x2000: FUSE response buffer (4096 bytes)
    let q_idx: u32 = 1;
    let q_size: u32 = 16;
    let mut vring_num = Vec::new();
    vring_num.extend_from_slice(&q_idx.to_le_bytes());
    vring_num.extend_from_slice(&q_size.to_le_bytes());
    send_msg_with_fds(
        sock_fd,
        VhostUserMsgHeader::new(VHOST_USER_SET_VRING_NUM, false, 8).with_need_reply(),
        &vring_num,
        &[],
    );
    let (_, ack) = read_reply(&mut stream).await;
    assert_eq!(u64::from_le_bytes(ack.try_into().unwrap()), 0);

    let mut vring_addr = Vec::new();
    vring_addr.extend_from_slice(&q_idx.to_le_bytes());
    vring_addr.extend_from_slice(&0u32.to_le_bytes());
    vring_addr.extend_from_slice(&(user_base + 0x0000).to_le_bytes()); // desc
    vring_addr.extend_from_slice(&(user_base + 0x0400).to_le_bytes()); // used
    vring_addr.extend_from_slice(&(user_base + 0x0200).to_le_bytes()); // avail
    vring_addr.extend_from_slice(&0u64.to_le_bytes()); // log
    send_msg_with_fds(
        sock_fd,
        VhostUserMsgHeader::new(VHOST_USER_SET_VRING_ADDR, false, 40).with_need_reply(),
        &vring_addr,
        &[],
    );
    let (_, ack) = read_reply(&mut stream).await;
    assert_eq!(u64::from_le_bytes(ack.try_into().unwrap()), 0);

    let mut vring_base = Vec::new();
    vring_base.extend_from_slice(&q_idx.to_le_bytes());
    vring_base.extend_from_slice(&0u32.to_le_bytes());
    send_msg_with_fds(
        sock_fd,
        VhostUserMsgHeader::new(VHOST_USER_SET_VRING_BASE, false, 8).with_need_reply(),
        &vring_base,
        &[],
    );
    let (_, ack) = read_reply(&mut stream).await;
    assert_eq!(u64::from_le_bytes(ack.try_into().unwrap()), 0);

    send_msg_with_fds(
        sock_fd,
        VhostUserMsgHeader::new(VHOST_USER_SET_VRING_CALL, false, 8).with_need_reply(),
        &(q_idx as u64).to_le_bytes(),
        &[call_fd.as_raw_fd()],
    );
    let (_, ack) = read_reply(&mut stream).await;
    assert_eq!(u64::from_le_bytes(ack.try_into().unwrap()), 0);

    send_msg_with_fds(
        sock_fd,
        VhostUserMsgHeader::new(VHOST_USER_SET_VRING_KICK, false, 8).with_need_reply(),
        &(q_idx as u64).to_le_bytes(),
        &[kick_fd.as_raw_fd()],
    );
    let (_, ack) = read_reply(&mut stream).await;
    assert_eq!(u64::from_le_bytes(ack.try_into().unwrap()), 0);

    let mut enable_payload = Vec::new();
    enable_payload.extend_from_slice(&q_idx.to_le_bytes());
    enable_payload.extend_from_slice(&1u32.to_le_bytes());
    send_msg_with_fds(
        sock_fd,
        VhostUserMsgHeader::new(VHOST_USER_SET_VRING_ENABLE, false, 8).with_need_reply(),
        &enable_payload,
        &[],
    );
    let (_, ack) = read_reply(&mut stream).await;
    assert_eq!(u64::from_le_bytes(ack.try_into().unwrap()), 0);

    // Helper to submit a 2-descriptor chain (desc 0 = FUSE request, desc 1 = FUSE reply)
    async fn submit_and_wait(
        ram: *mut u8,
        guest_base: u64,
        kick_fd: RawFd,
        call_fd: RawFd,
        req: &[u8],
        avail_seq: &mut u16,
    ) -> Vec<u8> {
        unsafe {
            std::ptr::copy_nonoverlapping(req.as_ptr(), ram.add(0x1000), req.len());
            // Desc 0: readable FUSE request
            let d0 = ram.add(0x0000);
            std::ptr::write_unaligned(d0 as *mut u64, guest_base + 0x1000);
            std::ptr::write_unaligned(d0.add(8) as *mut u32, req.len() as u32);
            std::ptr::write_unaligned(d0.add(12) as *mut u16, VRING_DESC_F_NEXT);
            std::ptr::write_unaligned(d0.add(14) as *mut u16, 1u16);
            // Desc 1: writable FUSE response (4096 bytes)
            let d1 = ram.add(0x0010);
            std::ptr::write_unaligned(d1 as *mut u64, guest_base + 0x2000);
            std::ptr::write_unaligned(d1.add(8) as *mut u32, 4096u32);
            std::ptr::write_unaligned(d1.add(12) as *mut u16, VRING_DESC_F_WRITE);
            std::ptr::write_unaligned(d1.add(14) as *mut u16, 0u16);

            let slot = (*avail_seq % 16) as usize;
            std::ptr::write_unaligned(ram.add(0x0204 + slot * 2) as *mut u16, 0u16);
            *avail_seq = avail_seq.wrapping_add(1);
            (&*(ram.add(0x0202) as *const AtomicU16)).store(*avail_seq, Ordering::Release);
        }
        let one: u64 = 1;
        assert_eq!(
            unsafe { libc::write(kick_fd, (&one as *const u64).cast(), 8) },
            8
        );

        // Wait for call_fd eventfd signal & used_idx without blocking tokio worker threads
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let used_idx =
                unsafe { (&*(ram.add(0x0402) as *const AtomicU16)).load(Ordering::Acquire) };
            if used_idx == *avail_seq {
                let mut cnt: u64 = 0;
                let _ = unsafe { libc::read(call_fd, (&mut cnt as *mut u64).cast(), 8) };
                let u_slot = (used_idx.wrapping_sub(1) % 16) as usize;
                let written = unsafe {
                    std::ptr::read_unaligned(ram.add(0x0404 + u_slot * 8 + 4) as *const u32)
                } as usize;
                let mut reply = vec![0u8; written];
                unsafe {
                    std::ptr::copy_nonoverlapping(ram.add(0x2000), reply.as_mut_ptr(), written);
                }
                return reply;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for virtqueue used_idx"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    // 3. Dispatch real FUSE_OPEN + FUSE_READ + FUSE_WRITE(-EROFS) over split-virtqueue!
    let mut avail_seq: u16 = 0;
    let readme_ino = vfs.resolve_path("resources/doc/readme.txt").unwrap();
    let open_reply = submit_and_wait(
        ram,
        guest_base,
        kick_fd.as_raw_fd(),
        call_fd.as_raw_fd(),
        &encode_fuse_request(FUSE_OPEN, 10, readme_ino, &[0u8; 8]),
        &mut avail_seq,
    )
    .await;
    assert_eq!(FuseOutHeader::from_le_bytes(&open_reply).unwrap().error, 0);
    let fh = u64::from_le_bytes(
        open_reply[FUSE_OUT_HEADER_LEN..FUSE_OUT_HEADER_LEN + 8]
            .try_into()
            .unwrap(),
    );

    let mut read_in = vec![0u8; 40];
    read_in[0..8].copy_from_slice(&fh.to_le_bytes());
    read_in[16..20].copy_from_slice(&64u32.to_le_bytes());
    let read_reply = submit_and_wait(
        ram,
        guest_base,
        kick_fd.as_raw_fd(),
        call_fd.as_raw_fd(),
        &encode_fuse_request(FUSE_READ, 11, readme_ino, &read_in),
        &mut avail_seq,
    )
    .await;
    assert_eq!(FuseOutHeader::from_le_bytes(&read_reply).unwrap().error, 0);
    assert_eq!(&read_reply[FUSE_OUT_HEADER_LEN..], b"hello world");

    let erofs_reply = submit_and_wait(
        ram,
        guest_base,
        kick_fd.as_raw_fd(),
        call_fd.as_raw_fd(),
        &encode_fuse_request(FUSE_WRITE, 12, readme_ino, &[]),
        &mut avail_seq,
    )
    .await;
    assert_eq!(
        FuseOutHeader::from_le_bytes(&erofs_reply).unwrap().error,
        -EROFS
    );

    // 4. Cyclic descriptor chain (`desc[0].next = 0`) is rejected with total_written == 0
    unsafe {
        let d0 = ram.add(0x0000);
        std::ptr::write_unaligned(d0 as *mut u64, guest_base + 0x1000);
        std::ptr::write_unaligned(d0.add(8) as *mut u32, 40u32);
        std::ptr::write_unaligned(d0.add(12) as *mut u16, VRING_DESC_F_NEXT);
        std::ptr::write_unaligned(d0.add(14) as *mut u16, 0u16);
        let slot = (avail_seq % 16) as usize;
        std::ptr::write_unaligned(ram.add(0x0204 + slot * 2) as *mut u16, 0u16);
        avail_seq = avail_seq.wrapping_add(1);
        (&*(ram.add(0x0202) as *const AtomicU16)).store(avail_seq, Ordering::Release);
    }
    let one: u64 = 1;
    assert_eq!(
        unsafe { libc::write(kick_fd.as_raw_fd(), (&one as *const u64).cast(), 8) },
        8
    );
    let cyc_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let used_idx = unsafe { (&*(ram.add(0x0402) as *const AtomicU16)).load(Ordering::Acquire) };
        if used_idx == avail_seq {
            let mut cnt: u64 = 0;
            let _ = unsafe { libc::read(call_fd.as_raw_fd(), (&mut cnt as *mut u64).cast(), 8) };
            let u_slot = (used_idx.wrapping_sub(1) % 16) as usize;
            let written =
                unsafe { std::ptr::read_unaligned(ram.add(0x0404 + u_slot * 8 + 4) as *const u32) };
            assert_eq!(written, 0, "cyclic descriptor chain must write 0 bytes");
            break;
        }
        assert!(
            std::time::Instant::now() < cyc_deadline,
            "timed out waiting for cyclic chain completion"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }

    // 5. Re-sending SET_MEM_TABLE restarts active queue workers cleanly
    send_msg_with_fds(
        sock_fd,
        VhostUserMsgHeader::new(VHOST_USER_SET_MEM_TABLE, false, mem_payload.len() as u32)
            .with_need_reply(),
        &mem_payload,
        &[mem_fd.as_raw_fd()],
    );
    let (_, ack) = read_reply(&mut stream).await;
    assert_eq!(u64::from_le_bytes(ack.try_into().unwrap()), 0);
    let post_remount_reply = submit_and_wait(
        ram,
        guest_base,
        kick_fd.as_raw_fd(),
        call_fd.as_raw_fd(),
        &encode_fuse_request(FUSE_WRITE, 13, readme_ino, &[]),
        &mut avail_seq,
    )
    .await;
    assert_eq!(
        FuseOutHeader::from_le_bytes(&post_remount_reply)
            .unwrap()
            .error,
        -EROFS
    );

    // 6. GET_VRING_BASE reflects exact processed avail index (5)
    send_msg_with_fds(
        sock_fd,
        VhostUserMsgHeader::new(VHOST_USER_GET_VRING_BASE, false, 8),
        &vring_base,
        &[],
    );
    let (_, base_reply) = read_reply(&mut stream).await;
    assert_eq!(u32::from_le_bytes(base_reply[4..8].try_into().unwrap()), 5);

    unsafe {
        libc::munmap(ram_ptr, mem_size);
    }
    let _ = shutdown_tx.send(true);
    let _ = server_task.await;
}
