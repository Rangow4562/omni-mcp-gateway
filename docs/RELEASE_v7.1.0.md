# Omni MCP Gateway `v7.1.0` — POSIX Virtual Filesystem (`mcpfs` Integration), Dual Backends & Linux FUSE3 / `virtio-fs`

**Release Date**: 2026-12-07

## Highlights

1. **Wire Reconciliation & Apache-2.0 Attribution (Phase 0)**:
   - Added root [`NOTICE`](../NOTICE) preserving `Copyright 2026, OpenAI` from `mcpfs`.
   - `SkillEngine::to_mcp_summary()` now emits `uri: "skill://<slug>/SKILL.md"`, `frontmatter: { name, description }`, and `resources` (`uri`, `name`, `mimeType`, `size`, `digest: "sha256:..."`) while preserving all legacy fields.
   - `SkillEngine::read_skill_directory()` emits `mimeType: "inode/directory"` on directories and `size` + `digest: "sha256:..."` on files; shared `SkillEngine::directory_read_mcp_result()` returns `{"uri", "resources", "entries", "resultType": "complete"}` across both `/omni/mcp` and `/<service>/mcp`.
   - Unified `enforce_mcp_route_auth(path, headers)` ensures `OMNI_REQUIRE_MCP_AUTH` protects `GET`, `POST`, and `DELETE` across `/omni/mcp`, `/groups/<slug>/mcp`, and `/<service>/mcp`.
   - Streamable HTTP conformance: HTTP `202 Accepted` (empty body) for JSON-RPC notifications, `Mcp-Session-Id` emission on `initialize` across all 3 MCP endpoints, HTTP `204 No Content` on `DELETE /*/mcp`, HTTP `405 Method Not Allowed` (`Allow: POST, DELETE`) on SSE-only `GET /omni/mcp` and `GET /groups/<slug>/mcp`, and `resources.listChanged: false` under HTTP `2026-07-28`.

2. **Pure-Safe `crates/omni-vfs` (Phase 1)**:
   - `#![forbid(unsafe_code)]`, Edition 2021, zero OpenSSL, zero `rmcp`, cross-platform virtual filesystem core adapted from `mcpfs`.
   - Decoupled async `VfsBackend` trait, `ToolCallRequest` with configurable `timeout` & `projection`, lossless `uri_path`/`component`/`Tree::merge`/`user.mcp.*` xattrs, `CatalogBudget` (64 MiB / 262,144 nodes), 16 MiB / 256-entry LRU/TTL single-flight `Cache` with monotonic `ObservedResource`, non-shadowing `--omni-project <f1,f2>` flag in generated tool scripts, and `--semantic` search hook.

3. **Dual Backends & Governance Bridge (Phase 2)**:
   - `OmniGatewayVfsBackend` (`src/extension/vfs_bridge.rs`): zero-hop in-process bridge scoped by `Fleet`, `ToolGroup`, `Service`, or `OmniProxy`, enforcing `VfsMutationPolicy` (`deny` default for `virtiofs`, `require-approval` default for local `mount` / `fs exec`), `_projection`, Hybrid RRF `SemanticIndex`, and gap-safe `EventBus` cache invalidation (plus `"registry.reloaded"` emitted from Postgres `LISTEN/NOTIFY`).
   - `RemoteMcpVfsBackend`: wraps hardened `HttpUpstreamSession` (`max_response_bytes` 16 MiB cap, `reinit_on_404: false` on `tools/call`, `DELETE` session teardown, HTTPS bearer-token guard, paginated `skills/list` + `resources/directory/read`) and `StdioUpstreamSession` inside bounded `tokio::task::spawn_blocking`.

4. **Cross-Platform `omni fs` CLI, REST & Governance Studio UI (Phase 3)**:
   - `omni fs {tree, ls, cat, xattr, search, exec, export}` works on Windows, macOS, and Linux; `__vfs-helper` and remote `--url` dispatch in `try_dispatch_offline_cli()` with zero DB/WAL initialization.
   - `GET /api/v1/vfs/tree?group=<slug>` (`AuthRole::Agent`, OpenAPI `3.1.0`) and copyable FUSE3 / `virtio-fs` mount commands in `ToolGroupsStudio` & `SkillsStudioModal`.

5. **Isolated Linux Kernel Adapters (Phase 4)**:
   - Added `crates/omni-vfs-ioctl` (with standalone `omni-fs-helper` binary), `crates/omni-fusefs` (`omni mount`), and `crates/omni-virtiofs` (`omni virtiofs` + `tests/vhost_user.rs`), strictly gated under `[target.'cfg(target_os = "linux")'.dependencies]` with clean non-Linux stubs.

6. **Observability, Config & CI/CD (Phase 5 & 6)**:
   - Added `OMNI_VFS_*` environment configuration knobs (`src/config.rs`, `.env.example`) and Prometheus `omni_vfs_*` metrics on `/metrics`.
   - Updated `.github/workflows/rust.yml`, `.github/workflows/release.yml`, and `Dockerfile` to build VFS features and static `omni-fs-helper` on Linux.
