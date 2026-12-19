# Changelog

All notable changes to Omni MCP. Per-release narrative notes live in [`docs/`](docs/).

## [7.5.0] - 2026-12-18

### Added
- **Keyless Multi-Cloud Workload Identity & Helm `ServiceAccount` (`P1-5`)**:
  - Upgraded pure-Rust HTTP blob client to `http_blob_exchange()` with lowercased response header capture, RFC 9112 `Transfer-Encoding: chunked` decoding, and cross-origin `301`/`302`/`303`/`307`/`308` redirect `Authorization`/`Cookie` header stripping.
  - Added `CachedCredential<T>` (300s pre-expiry refresh skew) and `parse_iso8601_epoch()`.
  - **AWS S3**: SigV4 `x-amz-security-token` + `X-Amz-Security-Token` support, `AWS_REGION`/`AWS_DEFAULT_REGION` fallback, and keyless credential chain: static → EKS Pod Identity (`AWS_CONTAINER_CREDENTIALS_FULL_URI` + re-reading `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`) → IRSA (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN` → STS `AssumeRoleWithWebIdentity` + zero-dep XML tag extractor).
  - **GCP GCS**: Auto-refreshing cached `OMNI_GCS_SA_KEY_FILE` JWTs (fixing 60-minute expiry) + strictly isolated GKE Workload Identity metadata server fallback (`GCE_METADATA_HOST` / `169.254.169.254`, `Metadata-Flavor: Google`).
  - **Azure Blob**: AKS Workload Identity (`AZURE_CLIENT_ID` + `AZURE_TENANT_ID` + re-reading `AZURE_FEDERATED_TOKEN_FILE` + `AZURE_AUTHORITY_HOST` → Entra `/oauth2/v2.0/token` → Bearer auth).
  - Added `deploy/helm/omni-mcp/templates/serviceaccount.yaml`, wired `serviceAccountName` and conditional `azure.workload.identity/use: "true"` in `deployment.yaml`, and added Workload Identity presets to `values-{aws-eks,gcp-gke,azure-aks}.yaml`.
- **Wasm ABI v3 Data-Plane Policy / Middleware Hooks (`P2-9`)**:
  - Added `omni::now_epoch_ms() -> i64` host import and `execute_wasm_abi_v3_policy()` in `src/data_plane/codemode/wasm_sandbox.rs` (pure side-effect-free execution reusing compiled-module SHA-256 LRU cache, default 50k fuel / 4 MiB memory).
  - Added `WasmPolicyHook` / `WasmPolicyHookRegistry` (`PreToolCall` | `PostToolResult`, `allow` | `deny` | `mutate`, `fail_open`, glob matching) invoked inside `MCPProxyGateway::handle_tools_call` with 0ns lock-free fast-path when empty and compile-time no-op when `sandbox-wasm` is disabled.
  - Added `GET/POST/DELETE /api/v1/wasm-hooks` (`AuthRole::Admin`, `501` when `!sandbox-wasm`) and OpenAPI 3.1.0 documentation.
- **Automated Git & OCI v1.1 Skill / Playbook Sync Daemon (`P2-10`)**:
  - Added `src/control_plane/skill_sync.rs` piggybacking on `AutoSyncScheduler::tick` (works with and without `async-runtime`), configurable via `OMNI_SKILL_SYNC_SOURCES` and `GET/POST/DELETE /api/v1/skills/sources` (`AuthRole::Admin`).
  - **Git**: SSRF-checked arg-array `Command::new("git")` (`--depth=1 --single-branch`, `GIT_TERMINAL_PROMPT=0`), `HEAD` revision diffing, `*/SKILL.md` ingestion via `publish_from_dir`, and `"skills.saved"` event publication.
  - **OCI v1.1**: Native pure-Rust client over `http_blob_exchange` handling `401 WWW-Authenticate: Bearer`, `Docker-Content-Digest` diffing, layer SHA-256 verification, cross-origin redirect auth stripping, JSON/per-file skill layers, and pure-Rust RFC 1951/1952 `.tar.gz`/`.tar` extraction with path-traversal and symlink/hardlink rejection.
- **Full-Stack CI Gate & Live PostgreSQL Tests (`P2-12`)**:
  - Added `tests/postgres_live_tests.rs` (`#[ignore]` live Postgres CRUD, binary skills, chunked `PostgresFileBlobBackend`, `McpTaskRecord`, and `OAuthTokenRecord`).
  - Added parallel `postgres-live`, `helm-k8s-lint`, and `docker-smoke` jobs to `.github/workflows/rust.yml`.
- **Phases 1–3 Foundations Included in `v7.5.0`**:
  - Zero-FS-side-effect remote CLI & hardened IPv6/SSRF validation (`P0-3`), cryptographically signed VFS mutation approvals (`P0-2`), binary SEP-2640 skill attachments (`P1-8`), native async `tokio`+`rustls` HTTP client (`P1-7`), real `2026-07-28` `subscriptions/listen` SSE push streaming (`P1-6`), dynamic `--watch-catalog` reload (`P0-4`), live pure-Rust Linux FUSE 7.31 / `vhost-user` `virtio-fs` data-plane (`P0-1`), and cross-platform read-only localhost WebDAV VFS mount adapter `omni fs serve-webdav` (`P2-11`).

## [7.1.0] - 2026-12-07

### Added
- **POSIX Virtual Filesystem (`mcpfs` Integration)**:
  - Added root `NOTICE` preserving `Copyright 2026, OpenAI` attribution.
  - Pure-safe (`#![forbid(unsafe_code)]`), Edition 2021 `crates/omni-vfs` with decoupled async `VfsBackend`, lossless `uri_path`/`component`/`Tree::merge`, `CatalogBudget` (64 MiB / 262,144 nodes), single-flight LRU/TTL `Cache`, non-shadowing `--omni-project <f1,f2>` flag, and `--semantic` search hook.
  - Dual-backend governance bridge (`src/extension/vfs_bridge.rs`): in-process `OmniGatewayVfsBackend` (`VfsScope`, `VfsMutationPolicy`, `_projection`, Hybrid RRF `SemanticIndex`, gap-safe `EventBus` cache invalidation) and `RemoteMcpVfsBackend` (hardened `HttpUpstreamSession` + `StdioUpstreamSession` in bounded `spawn_blocking`).
  - Cross-platform `omni fs {tree, ls, cat, xattr, search, exec, export}` CLI, `GET /api/v1/vfs/tree?group=<slug>` (`AuthRole::Agent`), and copyable FUSE3/`virtio-fs` mount snippets in `ToolGroupsStudio` & `SkillsStudioModal`.
  - Isolated Linux kernel adapters: `crates/omni-vfs-ioctl` (+ standalone `omni-fs-helper`), `crates/omni-fusefs` (`omni mount`), `crates/omni-virtiofs` (`omni virtiofs` + `tests/vhost_user.rs`) with clean non-Linux stubs.
  - `OMNI_VFS_*` config knobs, Prometheus `omni_vfs_*` metrics on `/metrics`, and `tests/vfs_protocol_interop_tests.rs` + `tests/vfs_core_tests.rs`.
- **Streamable HTTP & SEP-2640 Wire Reconciliation**:
  - `SkillEngine::to_mcp_summary()` emits `uri: "skill://<slug>/SKILL.md"`, `frontmatter`, and `resources` (`size`, `digest: "sha256:..."`); `resources/directory/read` emits `mimeType: "inode/directory"` and both `resources` & `entries` across `/omni/mcp` and `/<service>/mcp`.
  - Unified `enforce_mcp_route_auth()` across `GET`, `POST`, and `DELETE` on `/omni/mcp`, `/groups/<slug>/mcp`, and `/<service>/mcp`; HTTP `202` empty body for notifications, `Mcp-Session-Id` on `initialize`, `204` on `DELETE /*/mcp`, `405` (`Allow: POST, DELETE`) on SSE-only `GET`, and `resources.listChanged: false` under HTTP `2026-07-28`.

## [7.0.0] - 2026-11-29

### Breaking Security & Protocol Defaults
- **Absolute RFC 9728 `WWW-Authenticate` `resource_metadata`**: `unauthorized_response()` now emits absolute path-scoped `Bearer resource_metadata="{public_base_url}/.well-known/oauth-protected-resource{scope_suffix}"`.
- **Production OAuth Callback Guard**: Raw `?access_token=` query parameters on `/api/v1/oauth/callback` are rejected with HTTP `400` when `OMNI_ENV=production`.
- **MCP `2026-07-28` Capability Hygiene**: `build_server_capabilities()` omits legacy `"logging": {}` when negotiated protocol version is `>= "2026-07-28"`.

### Added
- **RFC 9728 Path-Scoped Discovery & `2026-07-28` Deprecation Scoping**:
  - Prefix-aware `GET /.well-known/oauth-protected-resource[/*]` driven by `OMNI_PUBLIC_BASE_URL` and `OMNI_OAUTH_AUTHORIZATION_SERVERS`.
  - Structured deprecation warnings, Merkle audit entries, `_meta.deprecationWarning`, and `OMNI_STRICT_2026_DEPRECATIONS=true` hard-rejection for `sampling/createMessage` across inbound RPC and `UpstreamCallbackHub`.
- **Unified OAuth 2.1 Engine (`src/server/oauth_as.rs`)**:
  - Always-available RFC 8414 `GET /.well-known/oauth-authorization-server` and RFC 7523 EMA/ID-JAG `POST /oauth/token` (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `client_secret_post` + `private_key_jwt`, `OMNI_EMA_TRUSTED_ISSUERS`, no `refresh_token`).
  - RFC 9207 `iss` validation on `/api/v1/oauth/callback`.
  - Opt-in self-contained OAuth 2.1 Authorization Server (`--features builtin-oauth-as`, zero new Cargo crates): `GET /oauth/authorize` (PKCE `S256` + CIMD + RFC 9207 `iss`), gated `POST /oauth/register` (`OMNI_OAUTH_AS_ALLOW_DCR`), `POST /oauth/token` (`authorization_code` + single-use rotating `refresh_token`), backed by `ChaCha20-Poly1305` encrypted `omni_oauth_as_tokens` across WAL, SQLite, and Postgres.
- **256 KiB Chunked Streaming Downloads & Wasm ABI v2 Write Path**:
  - Async & sync `listener.rs` streaming interception for `GET /api/v1/files/download/:file_id` via `FileBlobStore::read_range()` with sanitized `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, expiring HMAC tokens, `OMNI_FILE_DOWNLOAD_ALLOWED_ORIGINS`, and modular `FileTransferWireAdapter`.
  - Fuel-metered Wasm ABI v2 `omni::file_write_chunk` and `omni::file_commit` host imports attaching `_meta["io.modelcontextprotocol/files"]` + `resource_link`.
- **MCP Apps (`io.modelcontextprotocol/apps`, `src/extension/mcp_apps.rs`)**:
  - Self-contained inline Governance Studio views (`ui://omni/approval-card`, `ui://omni/task-drawer`, `ui://omni/codemode-dst`) served via `resources/list` & `resources/read` (`text/html;profile=mcp-app`) and linked via `_meta.ui.resourceUri`.
- **Per-Skill & Per-Task Context/Token Savings ROI Telemetry (`src/telemetry/token_savings.rs`)**:
  - Sharded `TokenSavingsTracker` hooked into `get_codemode_types`, `_projection`, and Code Mode VM, exporting Prometheus `/metrics` (`omni_tokens_{raw,emitted,saved}_total`), `GET /api/v1/telemetry/token-savings` (`AuthRole::Operator`), and Governance Studio **Observability → Context & Token ROI**.
- **Cloud-Agnostic Kubernetes Helm Chart & Any-IdP Overlays**:
  - Added `deploy/helm/omni-mcp/` with presets for AWS EKS (`s3`), GCP GKE (`gcs`), Azure AKS (`azure`), and Self-Hosted (`postgres`), plus `deploy/k8s/overlays/{keycloak,workos-authkit,okta-auth0,builtin-oauth-as}/` and hardened `docker-compose.yml`.
- **OpenAPI `3.1.0`, `skills.sh` Audit Cleanliness & Automated CI Drift Guards**:
  - Upgraded `/openapi.json` to `3.1.0`, remediated all `skills/*` bundles, synchronized `README.md`, and added `tests/v7_0_0_major_upgrade_tests.rs` + `tests/ci_drift_guards.rs`.

## [6.8.5] - 2026-11-28

### Added
- **Universal CLI/Coding-Agent Skills Suite (`skills/` + `AGENTS.md`)**:
  - Added 4 canonical, SEP-2640 + `agentskills.io` compliant skill bundles (`omni-mcp`, `omni-codemode`, `omni-cli`, `omni-enterprise`) with `references/*`, embedded into the Rust binary via `include_str!`.
  - Added root `AGENTS.md` for automatic discovery across Codex, OpenCode, Cursor, Antigravity, Copilot, and Claude Code.
- **Multi-Agent Plugin Manifests & Governed Enterprise Plugin Option**:
  - Added `.claude-plugin/plugin.json`, dual `.claude-plugin/marketplace.json` (`omni-mcp` Standard + `omni-mcp-enterprise` Enterprise), `.mcp.json`, `gemini-extension.json`, `plugins/antigravity/*`, `plugins/enterprise/*` (with `enterprise-policy.example.json`, `mcp_config.json`, `mcp_config.remote-bridge.json`, and IT rollout runbook), and expanded `examples/mcp-configs/` templates (VS Code/Copilot, Codex TOML, Windsurf, OpenCode, Cursor rules, Enterprise HTTP).
- **Embedded Rust Skills & Enterprise Plugin CLI (`src/extension/plugin.rs`)**:
  - Added pure-offline `omni skills install`, online `omni skills bootstrap [--group <slug>]`, and `omni plugin init|export|verify|agents` with HTTPS enforcement, plaintext secret leak detection, `enterprise-policy.json` generation, and SHA-256 tamper verification.
  - Added `GET /api/v1/plugin/manifest` (`AuthRole::Agent`) and Governance Studio UI **Skills Studio → Install & Enterprise Plugin** tab.
- **Enterprise Auth & Seeding Controls**:
  - Added `OMNI_REQUIRE_MCP_AUTH` (defaults to `true` on non-loopback hosts, enforcing HTTP `401` + RFC 9728 `WWW-Authenticate` on `/omni/mcp`, `/groups/<slug>/mcp`, and `/<service>/mcp`).
  - Added opt-in `OMNI_SEED_BUILTIN_SKILLS` (default `false`) and `omni migrate --to-v6.8.5`.

### Fixed
- **CLI Dispatch**: Added `"skills"` and `"plugin"` to `omni-gateway` CLI dispatch so `omni-gateway skills ...` and `npx @rangow2260/omni-mcp skills|plugin ...` execute the CLI instead of booting the HTTP server.
- **Tool Group Stdio Isolation**: Extracted unified `ProductionGatewayContext::handle_group_rpc()` shared by HTTP `POST /groups/<slug>/mcp` and `--stdio --group <slug>` (rejecting simultaneous `--server` + `--group` with exit code `2`).
- **OIDC/JWT Bind Validation**: Fixed `OmniConfig::validate_bind()` to accept `OMNI_JWT_SECRET` and `OMNI_OIDC_JWKS_URI` in addition to `OMNI_AUTH_SECRET`.
- **Tool Group HTTP Discovery**: Added `GET /groups/<slug>/mcp` JSON discovery metadata response and populated real capabilities via `build_server_capabilities()` on both `GET /omni/mcp` and `GET /groups/<slug>/mcp`.
- **Offline CLI Side Effects**: Dispatched pure-offline `skills install` and `plugin init|verify|agents|export` before `AifxCLI::new()` so they never touch `~/.omni/data` or PostgreSQL.
- **Auto-Synthesized Playbook Syntax**: Fixed `SkillEngine` playbook examples from `await omni.<srv>.<tool>({})` to `await codemode.<srv>.<tool>({})`.
- **YAML Frontmatter Parser**: Hardened `parse_skill_frontmatter()` to support multi-line `>` / `|` block scalars and ignore indented nested YAML keys.
- **Docker & Release Packaging**: Copied `skills/` and `AGENTS.md` into `Dockerfile` `rust-builder`, archived `omni-mcp-skills-and-plugins-v6.8.5.{tar.gz,zip}` in `.github/workflows/release.yml`, widened `SHA256SUMS`, and synced `ui/package-lock.json` to `6.8.5`.

## [6.8.0] - 2026-11-26

### Added
- **Unified `2026-07-28` Capability Negotiation, `server/discover` Parity & `PgWirePool`**:
  - Unified `build_server_capabilities()` and `ClientCapabilitiesMeta::from_params()` enforcing backward-compatible `elicitation: {}` -> `form`-only semantics across `/omni/mcp`, `/groups/<slug>/mcp`, and `/<service>/mcp`.
  - Enforced `group_slug` / `server_scope` isolation on `tasks/*` and `skills/*`.
  - Replaced single `wire_conn` in `PostgresRegistryBackend` with bounded `PgWirePool` (`OMNI_PG_POOL_SIZE=8`) and channel-dispatched `LISTEN/NOTIFY` (`omni_registry_changed` vs `omni_task_changed`).
- **Skills over MCP (`io.modelcontextprotocol/skills`, SEP-2640)**:
  - Added `SkillFileEntry`, `SkillRecord::validate()` (512 files / 16 MiB, YAML frontmatter `name`/`description`, path-traversal guard, deterministic `manifest_sha256`), `src/control_plane/skills.rs` (`SkillEngine` with curated + auto-synthesized Tool Group & Service playbooks), Postgres/SQLite/WAL persistence (`omni_skills`), MCP handlers (`skills/list`, `skills/get`, `resources/read` `skill://`, `resources/directory/read`), REST `/api/v1/skills*`, and CLI `omni skills list|publish|verify`.
- **Postgres HA-Backed MCP Tasks (`io.modelcontextprotocol/tasks`, GA)**:
  - Added `McpTaskRecord`, `omni_mcp_tasks` across Postgres/SQLite/WAL, `src/data_plane/task_runner.rs` (`TaskManager` with grace-window promotion returning `resultType: "task"`, bounded semaphore, 60s TTL reaper, Prometheus `omni_mcp_tasks_active` & `omni_mcp_tasks_total`).
  - Added cooperative `cancel_flag` to Code Mode VM `HostCallbacks` and Wasm `WasmHostState` (`CodeModeError::Cancelled` -> LIFO Saga rollback), and GA `tasks/get`, `tasks/update` (`inputResponses` -> `{}` ack + legacy `action` fallback), and `tasks/cancel` (`{}` ack).
- **Governance-Driven Elicitation (`form` & `url`) + Multi-Replica HA OAuth**:
  - Added `ElicitationPolicyRule` with strict secret-key & primitive-schema validator, `form`-mode MRTR `resultType: "input_required"` + Merkle audit on `accept`/`decline`, `url`-mode PKCE using `OMNI_PUBLIC_BASE_URL`, and shared `omni_oauth_flows`, `omni_oauth_tokens` (ChaCha20-Poly1305 AEAD), and `omni_upstream_callbacks` across Postgres/SQLite/WAL.
- **Feature-Gated File Uploads (`io.modelcontextprotocol/files`, SEP-2356), Wasm Guest ABI v2 & Studio UI v4**:
  - Added dual async/sync streaming upload bypass (`POST`/`PUT /api/v1/files/upload/:upload_id`, up to `OMNI_FILE_UPLOAD_MAX_BYTES=64 MiB`, `Transfer-Encoding: chunked`, `PUT` CORS), universal multi-cloud `FileBlobBackend` (`local`, `postgres`, `s3` SigV4, `gcs`, `azure`, `http`) in `src/storage/file_store.rs`, isolated `src/extension/file_uploads.rs` (`x-mcp-file`, `upload_required` MRTR, inline `<= 256 KiB`), Wasm Guest ABI v2 (`omni::file_stat`, `omni::file_read_chunk`), `HttpDownstreamClient::post_stream_file()`, chunked binary metadata in `GrpcDownstreamClient`, Governance Studio UI v4 (`SkillsStudioModal`, `TasksMonitorModal`, unified `ApprovalInboxModal`), and `omni migrate --to-v6.8`.

## [6.5.0] - 2026-11-21

### Added
- **Real PostgreSQL Wire Protocol v3.0 Cluster Backend (`src/storage/postgres_store.rs`)**:
  - Pure safe Rust (`#![forbid(unsafe_code)]`) PostgreSQL v3.0 wire protocol client (`SCRAM-SHA-256`, optional `rustls` SSLRequest, parameterized Extended Queries), idempotent `SCHEMA_SQL`, distributed atomic CAS (`DELETE FROM omni_suspended_frames WHERE execution_id = $1 RETURNING payload::text`), `LISTEN / NOTIFY` cluster cache invalidation, and cryptographic `AuditSink::verify_integrity()`.
  - Dynamic `OMNI_STORAGE_BACKEND=wal|sqlite|postgres` + `OMNI_DATABASE_URL` runtime wiring in `ProductionGatewayContext::new()` and `omni migrate --to-v6.5`.
- **Host-Bridged Wasm Plugins & Omni Wasm Guest ABI v1 (`src/data_plane/codemode/wasm_sandbox.rs`)**:
  - SHA-256 compiled `wasmi::Module` bounded LRU cache, `omni_alloc` / `omni_run` JSON linear-memory ABI, `omni::log_utf8` (PII-redacted), and governed `omni::call_tool` host bridge.
  - Native `.wasm` plugin tools (`ProtocolType::WasmPlugin`) registered via `POST /api/v1/wasm-tools` or `omni wasm register`.
- **Non-Blocking Async TLS (`AsyncTlsStream`), Full REST Verbs/Templates & Live HTTP/2 gRPC / Connect-RPC**:
  - Native non-blocking `tokio` + `rustls` `AsyncTlsStream` replacing `stream.into_std()` + `spawn_blocking` downgrades, serving concurrent HTTPS `/omni/mcp`, mTLS, and long-lived HTTPS `/api/v1/events` SSE streams.
  - `HttpDownstreamClient::request()` supporting `GET`/`POST`/`PUT`/`PATCH`/`DELETE`, OpenAPI `{param}` URL templates with path-traversal rejection, and live `https://` routing in `ProtocolTranslator`.
  - Live RFC 7540 HTTP/2 gRPC (`h2c` / TLS `h2`) & Connect-RPC client (`src/data_plane/downstream_grpc.rs`).
- **Bidirectional Server-Initiated MCP (`sampling`, `elicitation`, `roots`, `progress`, `cancelled`)**:
  - `UpstreamCallbackHub` coordinating reverse server-to-client requests across `StdioUpstreamSession` and `HttpUpstreamSession` SSE under `Deny`, `RelayToClient`, and `ApprovalGate` policies, plus `notifications/progress` SSE forwarding and `notifications/cancelled` bridging.
- **Hybrid BM25 + Dense Vector RRF Discovery & Canonical Semantic Cache (`src/data_plane/semantic_index.rs`)**:
  - Zero-external-API 256-dim local semantic embedder + optional `OMNI_EMBEDDING_URL` fused with Okapi BM25 via RRF, plus recursively key-canonicalized `SemanticResponseCache` with per-tool `cache_ttl_sec`.
- **`ChaCha20-Poly1305` AEAD Token Vault, Auto-Refresh OAuth, Argument ABAC & Tenant Quotas**:
  - `ring::aead::CHACHA20_POLY1305` `v2` token store with transparent `v6.0.0` read fallback, automatic `401 -> refresh_token` rotation, PKCE browser endpoints (`/api/v1/oauth/authorize/:server`, `/api/v1/oauth/callback`), declarative `ArgumentPolicyRule` guardrails, and sliding-window `TenantQuotaTracker`.
- **`src/server/` Modular Decomposition & Live Batching OTLP Worker (`src/telemetry/otlp.rs`)**:
  - Decomposed `src/server.rs` into `src/server/{mod,auth,http_codec,rest_api,mcp_router,sse,listener}.rs` and wired background `OtlpBatchWorker` with $p_{50}/p_{95}/p_{99}$ latency histograms.
- **Governance & Observability Studio v3 (`ui/src/`)**:
  - Added `ApprovalInboxModal`, `ObservabilityStudio` (W3C Trace Waterfall + Merkle Audit Explorer), `ImportConfigModal` (`mcp.json` wizard), and 1-click OAuth PKCE Connect on `ExternalServerInspector`.

## [6.0.0] - 2026-11-13

### Added
- **Feature-Gated Hybrid Runtime (`Cargo.toml`)**:
  - Added `os-csprng` (`getrandom`) in default features for OS CSPRNG entropy in `gather_entropy()`.
  - Added optional `tls-rustls` (`rustls` + `webpki-roots`) for native HTTPS upstream/downstream TLS without breaking cross-compilation.
  - Gated synthetic 3P demo token minting behind `#[cfg(any(feature = "testing-mocks", test))]` and added RFC 8693 OAuth token exchange (`OMNI_3P_TOKEN_ENDPOINT`).
- **Storage & Audit v2**:
  - Pluggable `RegistryStorageBackend` trait in `src/storage/wal_store.rs` with `ToolGroupRecord` WAL & snapshot persistence.
  - Bounded `VecDeque` sliding-window Merkle audit log with automatic segment rotation and HMAC-SHA256 signed `.ckpt` checkpoints verified by `verify_chain()`.
- **Full MCP Aggregation & Tool Groups**:
  - Virtual Tool Groups (`/api/v1/groups`, `POST /groups/<slug>/mcp`).
  - External `resources/*` (`ext://<slug>/<uri>`) and `prompts/*` (`<slug>:<prompt>`) aggregation in `OmniMCPServer`.
  - Concurrent ID-multiplexed stdio reader (`src/upstream/stdio.rs`) with per-tool `timeout_ms`.
  - Streamable HTTP SSE (`text/event-stream`) client response parsing and `Last-Event-ID` tracking (`src/upstream/http.rs`).
  - Opt-in background `AutoSyncScheduler` when `sync_interval_sec` is set.
- **Auth & Live Events**:
  - HS256 JWT validation with `exp`, `nbf`, `iss`, and RFC 8707 `aud` checks (`OMNI_JWT_SECRET`).
  - `GET /api/v1/events` SSE endpoint and CIMD metadata in `/.well-known/oauth-protected-resource`.
- **Code Mode v2 & Modularization**:
  - Split monolithic `codemode.rs` into `src/data_plane/codemode/{mod,typegen,parser,parallelizer,columnar,vm,tests}.rs`.
  - Recursive `$ref`/`$defs`, `enum`, `oneOf`/`anyOf`, typed arrays, and JSDoc comments in `CodeModeTypeGenerator`.
  - `try/catch/finally`, `throw`, object/array destructuring, template literals, and `Promise.all` parallel batching in the Code Mode VM.
- **CLI Onboarding**:
  - `omni import <mcp.json>` (converting plaintext `env` secrets to `{env:KEY}` refs) and `omni migrate --to-v6`.

## [5.0.0] - 2026-11-01

### Added
- **Full MCP `2026-07-28` Protocol Conformance (B1–B10)**:
  - Required `"resultType": "complete"` on successful responses and `"resultType": "input_required"` with `requestState` for multi-round-trip requests (B1).
  - Deterministic tool, resource, and prompt sorting with caching directives (`ttlMs` and `cacheScope: "workspace"`) on catalog endpoints (B2).
  - Streamable HTTP `Mcp-Method` and `Mcp-Name` header enforcement and echo on POST `/omni/mcp` and `/<service>/mcp` (B3).
  - Strict client capability validation (`-32021`) on `initialize`, and pruning of deprecated endpoints (`ping`, `logging/setLevel`, `roots/list_changed`) under `2026-07-28` (B4).
  - Spec-reserved error code allocation (`-32020..-32099` for spec definitions, `-32000..-32019` for gateway implementation codes) (B5).
  - RFC 9728 protected-resource metadata (`/.well-known/oauth-protected-resource`), HTTP 401 `WWW-Authenticate: Bearer resource_metadata=...`, and HTTP 403 `insufficient_scope` (B6).
  - Tasks extension (`io.modelcontextprotocol/tasks`) with `tasks/get` and `tasks/update` endpoints (B7).
  - Feature-gated `/sse` transport returning `410 Gone` by default (enabled via optional `--features legacy-sse`) (B8).
  - Structural response validation via `validate_mcp_response` across all supported protocol revisions (B10).
- **Architecture, Stability & Tooling (D7, D8, C1)**:
  - $O(1)$ ring-buffer trace eviction via `VecDeque<TraceSpan>` in production gateway context (D7).
  - Versioned REST routes `/api/v1/*` aliased to `/api/*` and OpenAPI 3.1 specification at `/openapi.json` and `/api/v1/openapi.json` (D8).
  - Database and configuration state migration tool via `omni-gateway migrate` (D8).
  - Subcommand execution supporting direct commands (`list`, `search`, `call`, `bench`, `codemode`, `types`, `resume`, `simulate`, `migrate`) without requiring `mcp` prefix (C1).

### Changed
- **Breaking**: Gateway implementation error codes renumbered from `-32029..-32038` to `-32004..-32013`, with backward-compatible `data.legacy_code` preserved in responses.
- **Breaking**: All `/api/*` and `/api/v1/*` endpoints require Bearer authentication with role-based access control (`Agent`, `Operator`, `Approver`, `Admin`).
- **Breaking**: Default bind address is `127.0.0.1`. Non-loopback network binds strictly require `OMNI_AUTH_SECRET`.

## [5.0.0-alpha.2] - 2026-10-31

### Added
- Phase 1 & 2 Trust Boundary Reset:
  - Atomic compare-and-swap (CAS) frame consumption under write lock to eliminate concurrent double-resume vulnerability (A5).
  - Approver argument digest verification preventing argument manipulation between suspension and resumption (A5).
  - Strict HTTP request framing: persistent `BufReader` across keep-alive loops, digit-only Content-Length validation, rejection of chunked transfer-encoding without content-length with 501, and connection termination on body size limit violations (A9).
  - Worker pool resilience: `std::panic::catch_unwind` boundary preventing worker thread death on panic, and bounded queue with 503 Service Unavailable when saturated (A8, A14).
  - Hardened authentication principal extraction: rate-limiting keys and actor identities derived strictly from authenticated claims, discarding client-supplied `X-Caller-Actor` (A12).
  - Bounded rate limiter state with TTL-based and LRU eviction limiting memory consumption (A12).
  - Fsync durability: added `flush()` and `sync_all()` on WAL mutations, snapshot renames, and audit trail appends (A13).
  - Protocol negotiation honesty: `2026-07-28` set to `implemented: false` until Part B protocol changes are fully implemented, falling back cleanly to `2025-11-25`.

### Changed
- CLI enhancement: Subcommand dispatch for `--version`, `-V`, `version`, and `aifx ...` commands (C1).
- Scrubbed inaccurate Rhai compatibility claims; documented as JS/TS syntax with closure support (C3).
- Neutral branding & demo catalog: Scrubbed Uber-specific naming references and "Rust 2.0" branding across codebase, adopting neutral fleet/rides service naming with backward-compatible aliases (C6).

## [4.7.1] - 2026-10-31

### Fixed
- Hotfix for Step 0 & Phase 1 trust boundary items (A1, A2, A3, A4, A7, A10, A11 default bind & secret validation).

## [4.7.0] - 2026-10-30

### Added
- Per-revision MCP protocol capability table and `negotiate_protocol_version()` (only revisions flagged `implemented` are offered).
- Error codes `-32036` MEMORY_EXHAUSTED, `-32037` TIMEOUT, `-32038` APPROVAL_INVALID (reserved/defined).
- Cargo package metadata (license, repository, homepage, keywords, categories).
- Version drift guard v2 (README links, Dockerfile label, npm wrapper, Cargo.lock, `docs/` release notes).

### Changed
- Release/roadmap documents moved to `docs/`.
- README: wire translation and Muttley delegation relabelled **Simulated** (in-memory); `/sse` marked deprecated.

## [4.6.0]
See [docs/RELEASE_v4.6.0.md](docs/RELEASE_v4.6.0.md).

## [4.5.0]
See [docs/RELEASE_v4.5.0.md](docs/RELEASE_v4.5.0.md).
