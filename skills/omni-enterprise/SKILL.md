---
name: omni-enterprise
description: Deploy, govern, and operate OmniMCP v7.5.0 in enterprise environments with remote Streamable HTTP, OMNI_REQUIRE_MCP_AUTH, OIDC/JWKS + RFC 9728 path-scoped discovery, EMA/ID-JAG (RFC 7523), opt-in builtin-oauth-as, RBAC, Tool Group isolation, POSIX VFS (FUSE3 / virtio-fs / WebDAV / omni fs), Postgres HA, Keyless Multi-Cloud Workload Identity (EKS/GKE/AKS), Wasm ABI v3 policy hooks, Git/OCI skill sync, OTLP tracing, Token Savings ROI telemetry, and Merkle audit verification.
---

# OmniMCP Enterprise Operations & Governance Skill (`v7.5.0`)

Use this skill when deploying, securing, or distributing OmniMCP across enterprise teams and coding-agent fleets.

## 1. Remote Streamable HTTP, RFC 9728 Discovery & OAuth 2.1 / EMA

When binding to a non-loopback interface (`OMNI_HOST=0.0.0.0`):
- `validate_bind()` requires at least one of `OMNI_AUTH_SECRET`, `OMNI_JWT_SECRET`, or `OMNI_OIDC_JWKS_URI`.
- `OMNI_REQUIRE_MCP_AUTH` defaults to **`true`** on non-loopback hosts (and `false` on loopback unless explicitly enabled).
- Unauthenticated requests to `/omni/mcp`, `/groups/<slug>/mcp`, or `/<service>/mcp` return HTTP `401 Unauthorized` with an **absolute** RFC 9728 `WWW-Authenticate: Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource<scope_suffix>"` header.
- Configure external IdPs (`Keycloak`, `WorkOS AuthKit`, `Okta`, `Auth0`, `Entra ID`) via `OMNI_OAUTH_AUTHORIZATION_SERVERS` and `OMNI_EMA_TRUSTED_ISSUERS` (for RFC 7523 `jwt-bearer` EMA/ID-JAG exchange on `POST /oauth/token`), or compile with `--features builtin-oauth-as` for a turnkey self-contained OAuth 2.1 Authorization Server (PKCE `S256` + CIMD + RFC 9207 `iss` + `ChaCha20-Poly1305` encrypted `omni_oauth_as_tokens`).
- Set `OMNI_STRICT_2026_DEPRECATIONS=true` to hard-reject legacy `sampling/createMessage` under MCP `2026-07-28`.
- **Kubernetes Secret Hygiene**: Mount `OMNI_AUTH_SECRET`, `OMNI_DATABASE_URL`, and cloud storage credentials exclusively from Kubernetes `Secret` `envFrom`/`secretKeyRef` — never inline secrets in manifests or CLI flags.

### RBAC Hierarchy
- `Agent` (lowest): MCP execution (`/omni/mcp`, `/groups/<slug>/mcp`), `/api/v1/servers`, `/api/v1/groups`, `/api/v1/vfs/tree`, `/api/v1/skills` (GET), `/api/v1/plugin/manifest` (GET), `/api/v1/codemode/eval`.
- `Operator`: Observability (`/api/v1/traces`, `/api/v1/audit`, `/api/v1/audit/verify`, `/api/v1/tasks` GET).
- `Approver`: HITL approvals & elicitation (`/api/v1/codemode/resume`, `/api/v1/callbacks/*`, `/api/v1/tasks/*` POST). Separation of Duties enforces that the approver must differ from the initiating actor.
- `Admin`: Registry mutations, external server onboarding, skill publishing/deletion, Git/OCI skill sync sources (`/api/v1/skills/sources`), Wasm tool registration, and Wasm ABI v3 policy hooks (`/api/v1/wasm-hooks`).

## 2. Tool Group Isolation

Create scoped Tool Groups (e.g., `billing`, `read-only-analytics`) and point enterprise coding agents to:
- Remote HTTP: `https://mcp.corp.example.com/groups/<slug>/mcp`
- Local/Bastion Stdio: `omni-gateway --stdio --group <slug>`

Both transports enforce identical isolation across `tools/list`, `tools/call`, `resources/list`, `resources/read`, `prompts/list`, `prompts/get`, `skills/list`, `skills/get`, and `tasks/*`.

## 3. Enterprise Plugin Distribution & Air-Gapped MDM

1. **Generate an Enterprise Plugin**:
   ```bash
   omni plugin init --mode enterprise --agent all \
     --gateway-url https://mcp.corp.example.com \
     --group billing \
     --auth-env OMNI_AUTH_TOKEN \
     --out ./enterprise-plugin
   ```
   Guardrails: enforces `https://`, rejects plaintext secrets in `--auth-env` or `--gateway-url`, emits `enterprise-policy.json` and `MANIFEST.sha256`.
2. **Export an Air-Gapped MDM Bundle** (includes all agent manifests, Claude dual marketplace, 4 built-in skills, optional live registry skills, `enterprise-policy.json`, and `SHA256SUMS`):
   ```bash
   omni plugin export --enterprise \
     --gateway-url https://mcp.corp.example.com \
     --include-registry-skills \
     --out ./mdm-bundle
   ```
3. **Verify Cryptographic Integrity Before Rollout**:
   ```bash
   omni plugin verify ./mdm-bundle
   ```
4. **Self-Service Manifest API**: Authenticated agents or Governance Studio UI can fetch live client configs via `GET /api/v1/plugin/manifest?agent=claude&mode=enterprise&group=billing`.

## 4. High Availability, Storage, Blobs, Telemetry & Audit

- **PostgreSQL HA**: Set `OMNI_STORAGE_BACKEND=postgres`, `OMNI_DATABASE_URL`, and `OMNI_PG_POOL_SIZE` (default `8`). Multi-pod convergence runs over `PgWirePool` + `LISTEN/NOTIFY` (`omni_registry_changed`, `omni_task_changed`).
- **Multi-Cloud File Blobs & Keyless Workload Identity**: `OMNI_FILE_STORAGE_BACKEND=local|s3|gcs|azure|postgres|http` with automatic EKS Pod Identity / IRSA, GKE Workload Identity, and AKS Workload Identity token refresh.
- **Wasm Guest ABI v2 & v3 Policy Hooks**: Register zero-trust Wasm tools via `omni wasm register` and `PreToolCall`/`PostToolResult` data-plane policy hooks via `/api/v1/wasm-hooks` with deterministic fuel & memory limits.
- **Automated Git & OCI v1.1 Skill Sync**: Configure `OMNI_SKILL_SYNC_SOURCES` or `/api/v1/skills/sources` for periodic digest-verified skill synchronization.
- **Observability & Audit**: Configure `OMNI_OTLP_ENDPOINT` for W3C Trace Context spans and verify tamper-evident logs via `GET /api/v1/audit/verify` (SHA-256 Merkle chain).

See `references/enterprise-env.md` for the complete environment variable matrix.
