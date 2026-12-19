# OmniMCP `v7.5.0` Release Notes

**Release Date**: 2026-12-18  
**Guarantees Preserved**: `0` new external Cargo crates · `0` database schema migrations · `#![forbid(unsafe_code)]` on root `omni-mcp` and `crates/omni-vfs`

---

## Highlights

### 1. Keyless Multi-Cloud Workload Identity & Helm `ServiceAccount` (`P1-5`)
- **HTTP Blob Exchange Upgrade** (`src/storage/file_store.rs`): Added `http_blob_exchange()` with lowercased response header capture, RFC 9112 `Transfer-Encoding: chunked` decoding, and cross-origin redirect handling that strips `Authorization`, `Proxy-Authorization`, and `Cookie` headers.
- **Automatic Pre-Expiry Credential Caching**: Added `CachedCredential<T>` (300s pre-expiry refresh skew) and `parse_iso8601_epoch()`.
- **AWS S3**: SigV4 `x-amz-security-token` canonical signing + `X-Amz-Security-Token` header, `AWS_REGION`/`AWS_DEFAULT_REGION` fallback, and automatic credential chain: static → **EKS Pod Identity** (`AWS_CONTAINER_CREDENTIALS_FULL_URI` + re-read `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`) → **IRSA** (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN` → STS `AssumeRoleWithWebIdentity` + zero-dep XML tag extractor).
- **GCP GCS**: Fixed 60-minute `OMNI_GCS_SA_KEY_FILE` JWT expiry via auto-refreshing cache + strictly isolated **GKE Workload Identity** metadata server fallback (`GCE_METADATA_HOST` / `169.254.169.254`, `Metadata-Flavor: Google`).
- **Azure Blob**: Added **AKS Workload Identity** (`AZURE_CLIENT_ID` + `AZURE_TENANT_ID` + re-read `AZURE_FEDERATED_TOKEN_FILE` + optional `AZURE_AUTHORITY_HOST` → Entra `/oauth2/v2.0/token` → Bearer auth).
- **Kubernetes Helm Chart**: Added `deploy/helm/omni-mcp/templates/serviceaccount.yaml`, wired `serviceAccountName` and conditional `azure.workload.identity/use: "true"` in `templates/deployment.yaml`, and updated `values-{aws-eks,gcp-gke,azure-aks}.yaml`.

### 2. Wasm ABI v3 Data-Plane Policy / Middleware Hooks (`P2-9`)
- Added `omni::now_epoch_ms() -> i64` host import and `WasmSandboxExecutor::execute_wasm_abi_v3_policy()` (pure side-effect-free execution with zero tool callbacks/file access, reusing compiled-module SHA-256 LRU cache, default 50k fuel / 4 MiB memory).
- Added `WasmPolicyHook` (`PreToolCall` | `PostToolResult`, `allow` | `deny` | `mutate`, glob `server_pattern`/`tool_pattern`, `fail_open`) invoked inside `MCPProxyGateway::handle_tools_call` (routing direct MCP, `omni_execute_tool`, and Code Mode tool calls) with a 0ns lock-free fast-path when empty and compile-time no-op when `sandbox-wasm` is off.
- Added `GET/POST/DELETE /api/v1/wasm-hooks` (`AuthRole::Admin`; HTTP `501` if `!sandbox-wasm`), OpenAPI `3.1.0` docs, and `OMNI_WASM_POLICY_HOOKS` env bootstrap.

### 3. Automated Git & OCI v1.1 Skill / Playbook Sync Daemon (`P2-10`)
- Piggybacks on `AutoSyncScheduler::tick` (`src/server/mod.rs`) so periodic sync works with and without `async-runtime`.
- Configured via `OMNI_SKILL_SYNC_SOURCES` and `GET/POST/DELETE /api/v1/skills/sources` (`AuthRole::Admin`).
- **Git**: SSRF-checked arg-array `Command::new("git")` (`--depth=1 --single-branch`, `GIT_TERMINAL_PROMPT=0`), `HEAD` diffing, `*/SKILL.md` ingestion via `publish_from_dir`.
- **OCI v1.1**: Native pure-Rust client over `http_blob_exchange` handling `401 WWW-Authenticate: Bearer`, `Docker-Content-Digest` change detection, layer SHA-256 verification, cross-origin redirect auth stripping, JSON/per-file layers, and pure-Rust RFC 1951/1952 `.tar.gz`/`.tar` extraction with path-traversal and symlink/hardlink rejection.

### 4. Full-Stack CI Gate & Security/VFS Upgrades (`P0-1`, `P0-2`, `P0-3`, `P0-4`, `P1-6`, `P1-7`, `P1-8`, `P2-11`, `P2-12`)
- Added `tests/postgres_live_tests.rs` (`#[ignore]` live Postgres 16 suite) and 3 parallel CI jobs (`postgres-live`, `helm-k8s-lint`, `docker-smoke`) in `.github/workflows/rust.yml`.
- Live pure-Rust Linux FUSE 7.31 / `vhost-user` `virtio-fs` data-plane (`fuse_wire.rs`, inline 4 KiB `_IOW`/`_IOWR` ioctls, `REPLY_ACK`, `fstat` backing guard, cycle-safe descriptor walk), dynamic `--watch-catalog` reload (`ino_to_idx` + `Tree::remap_inodes`), native async `tokio`+`rustls` HTTP client with shared `OnceLock<Arc<rustls::ClientConfig>>`, real `2026-07-28` `subscriptions/listen` SSE push streaming with `Last-Event-ID` replay, cryptographically verified VFS mutation approvals (`VfsApprovalSigner`, `POST /api/v1/vfs/approve`, `omni fs approve`), zero-FS-side-effect remote CLI & hardened IPv6 SSRF guard, binary SEP-2640 skill attachments, and cross-platform read-only localhost WebDAV VFS mount adapter (`omni fs serve-webdav`).
- Also added `POST /api/v1/skills/sources/{id}/sync`, Wasm ABI v2 nested `omni::call_tool` policy hook enforcement, policy-generation `SemanticResponseCache` invalidation, and `deploy/k8s/base/` so all 4 Kustomize overlays render cleanly out of the box.
