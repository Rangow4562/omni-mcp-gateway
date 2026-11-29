# OmniMCP `v7.0.0` Release Notes

**Release Date**: 2026-11-29  
**Upgrade Path**: Direct major release from `v6.8.5` → `v7.0.0`  
**Zero New Cargo Dependencies** · `#![forbid(unsafe_code)]` · **MSRV `1.75.0`**

## Highlights

### 1. Standards-Compliant Remote OAuth & `2026-07-28` Protocol Hygiene
- **Path-Scoped RFC 9728 Discovery**: `GET /.well-known/oauth-protected-resource` and `GET /.well-known/oauth-protected-resource/*` derive `resource` from `OMNI_PUBLIC_BASE_URL` + scope suffix and advertise `OMNI_OAUTH_AUTHORIZATION_SERVERS`.
- **Absolute `WWW-Authenticate` `resource_metadata`**: `401 Unauthorized` responses emit `Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource<scope_suffix>"`.
- **MCP `2026-07-28` Deprecation Scoping**: `build_server_capabilities()` omits `"logging": {}` for `>= 2026-07-28`. Inbound and upstream `sampling/createMessage` emit structured warnings, Merkle audit entries, `_meta.deprecationWarning`, and hard-reject with `METHOD_NOT_FOUND` when `OMNI_STRICT_2026_DEPRECATIONS=true`.

### 2. Unified OAuth 2.1 Engine (EMA / ID-JAG & `--features builtin-oauth-as`)
- **Always-Available EMA / ID-JAG (RFC 7523)**: `GET /.well-known/oauth-authorization-server` (RFC 8414) and `POST /oauth/token` (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`) supporting `client_secret_post` and `private_key_jwt`, issuer validation against `OMNI_EMA_TRUSTED_ISSUERS`, and short-lived Bearer tokens without `refresh_token`.
- **RFC 9207 `iss` & Production Callback Hardening**: `/api/v1/oauth/callback` enforces exact `iss` match against persisted `expected_issuer` and rejects raw `?access_token=` when `OMNI_ENV=production`.
- **Opt-In Built-In OAuth 2.1 AS (`--features builtin-oauth-as`)**: Self-contained `GET /oauth/authorize` (PKCE `S256` + CIMD + RFC 9207 `iss`), gated `POST /oauth/register` (`OMNI_OAUTH_AS_ALLOW_DCR=true`), and `POST /oauth/token` (`authorization_code` + single-use rotating `refresh_token`) persisted with `ChaCha20-Poly1305` encryption in `omni_oauth_as_tokens` across WAL, SQLite, and PostgreSQL.

### 3. Zero-RAM-Spike Outbound Streaming Downloads & Wasm ABI v2 Write Path
- **256 KiB Chunked Streaming**: Async and sync listeners intercept `GET /api/v1/files/download/:file_id` and stream `256 KiB` chunks via `FileBlobStore::read_range()` with sanitized `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, expiring HMAC tokens, and `OMNI_FILE_DOWNLOAD_ALLOWED_ORIGINS`.
- **Wasm ABI v2 Artifact Output**: Added fuel-metered `omni::file_write_chunk` and `omni::file_commit` host imports attaching `_meta["io.modelcontextprotocol/files"]` and `resource_link` entries.

### 4. MCP Apps (`io.modelcontextprotocol/apps`)
- Added self-contained inline Governance Studio HTML apps (`ui://omni/approval-card`, `ui://omni/task-drawer`, `ui://omni/codemode-dst`) served via `resources/list` & `resources/read` (`text/html;profile=mcp-app`) and linked via `_meta.ui.resourceUri`.

### 5. Context & Token Savings ROI Telemetry
- Added sharded `TokenSavingsTracker` (`src/telemetry/token_savings.rs`) measuring BM25 typegen, `_projection`, and Code Mode compression, exported on `/metrics`, `GET /api/v1/telemetry/token-savings` (`AuthRole::Operator`), and Governance Studio **Observability → Context & Token ROI**.

### 6. Cloud-Agnostic Kubernetes Helm Chart, Any-IdP Overlays & CI Drift Guards
- Added `deploy/helm/omni-mcp/` (`values-{aws-eks,gcp-gke,azure-aks,self-hosted}.yaml`, all 6 `fileStorage.backend` drivers), `deploy/k8s/overlays/{keycloak,workos-authkit,okta-auth0,builtin-oauth-as}/`, hardened `docker-compose.yml`, remediated `skills/*`, OpenAPI `3.1.0`, and automated `tests/ci_drift_guards.rs` + `tests/v7_0_0_major_upgrade_tests.rs`.
