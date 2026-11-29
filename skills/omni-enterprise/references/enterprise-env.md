# OmniMCP Enterprise Environment Variables (`v7.0.0`)

## Network, OAuth 2.1 & Authentication
| Variable | Default | Description |
| :--- | :--- | :--- |
| `OMNI_HOST` | `127.0.0.1` | Bind host (`0.0.0.0` requires auth configured). |
| `OMNI_PORT` | `8080` | Bind port. |
| `OMNI_PUBLIC_BASE_URL` | `http://<host>:<port>` | External HTTPS URL advertised in absolute RFC 9728 `WWW-Authenticate` `resource_metadata`, RFC 8414 metadata & manifests. |
| `OMNI_REQUIRE_MCP_AUTH` | `true` (non-loopback), `false` (loopback) | Enforces HTTP 401 + absolute RFC 9728 on `/omni/mcp`, `/groups/<slug>/mcp`, `/<service>/mcp`. |
| `OMNI_OAUTH_AUTHORIZATION_SERVERS` | `[OMNI_OIDC_ISSUER]` or `["{public_base_url}/oauth"]` | Comma-separated external OAuth 2.1 Authorization Server URLs (Keycloak, WorkOS AuthKit, Okta, Auth0, Entra ID). |
| `OMNI_EMA_TRUSTED_ISSUERS` | _(empty)_ | Comma-separated trusted Enterprise-Managed Authorization (EMA / ID-JAG, RFC 7523 `jwt-bearer`) issuers. |
| `OMNI_OAUTH_AS_ALLOW_DCR` | `false` | Enables `POST /oauth/register` Dynamic Client Registration when compiled with `--features builtin-oauth-as`. |
| `OMNI_STRICT_2026_DEPRECATIONS` | `false` | When `true`, rejects deprecated `sampling/createMessage` under MCP `2026-07-28` with `METHOD_NOT_FOUND`. |
| `OMNI_AUTH_SECRET` | _(empty)_ | Comma-separated `role:secret[:id]` static bearer credentials (mount from Kubernetes Secret). |
| `OMNI_JWT_SECRET` | _(empty)_ | HS256 JWT signing secret (mount from Kubernetes Secret). |
| `OMNI_OIDC_JWKS_URI` | _(empty)_ | OIDC JWKS endpoint for RS256/ES256/EdDSA JWT validation. |
| `OMNI_OIDC_ISSUER` | _(empty)_ | Expected `iss` claim for OIDC tokens. |
| `OMNI_OIDC_AUDIENCE` | _(empty)_ | Expected `aud` claim (RFC 8707 resource indicator). |
| `OMNI_CORS_ORIGINS` | _(empty)_ | Comma-separated allowed browser origins. |

## Skills, Tasks, MCP Apps & Extensions
| Variable | Default | Description |
| :--- | :--- | :--- |
| `OMNI_ENABLE_SKILLS_EXTENSION` | `true` | Enable SEP-2640 `io.modelcontextprotocol/skills`. |
| `OMNI_SEED_BUILTIN_SKILLS` | `false` | Opt-in auto-seeding of the 4 built-in usage skills on startup. |
| `OMNI_ENABLE_TASKS_EXTENSION` | `true` | Enable MCP Tasks GA (`tasks/get`, `tasks/update`, `tasks/cancel`). |
| `OMNI_ENABLE_APPS_EXTENSION` | `true` | Enable MCP Apps (`io.modelcontextprotocol/apps`, `ui://omni/*`). |
| `OMNI_TASK_SYNC_GRACE_MS` | `250` | Duration before async promotion to durable task. |
| `OMNI_MAX_CONCURRENT_TASKS` | `64` | Maximum concurrent background tasks per pod. |
| `OMNI_ENABLE_FILE_UPLOADS_EXTENSION` | `false` | Enable SEP-2356/2631 streaming file uploads & 256 KiB chunked downloads (`x-mcp-file`). |
| `OMNI_FILE_DOWNLOAD_ALLOWED_ORIGINS` | _(empty)_ | Optional comma-separated `Origin` allowlist for `GET /api/v1/files/download/:file_id`. |
| `OMNI_FILE_STORAGE_BACKEND` | `local` | `local`, `s3`, `gcs`, `azure`, `postgres`, or `http`. |

## Storage & Observability
| Variable | Default | Description |
| :--- | :--- | :--- |
| `OMNI_STORAGE_BACKEND` | `wal` | `wal`, `sqlite`, or `postgres`. |
| `OMNI_DATABASE_URL` | _(empty)_ | PostgreSQL DSN or SQLite file path. |
| `OMNI_PG_POOL_SIZE` | `8` | `PgWirePool` connection pool size (1–128). |
| `OMNI_OTLP_ENDPOINT` | _(empty)_ | OpenTelemetry OTLP/HTTP trace export endpoint. |
| `OMNI_ENABLE_PII_REDACTION` | `true` | Automatic PII redaction on logs and responses. |
