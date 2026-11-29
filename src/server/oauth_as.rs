//! Unified OAuth 2.1 Engine for OmniMCP v7.0.0:
//! - Always-available RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`)
//! - Always-available Enterprise-Managed Authorization (EMA / ID-JAG, RFC 7523 `jwt-bearer`)
//!   supporting `client_secret_post` and `private_key_jwt` on `POST /oauth/token`
//! - Opt-in Self-Contained OAuth 2.1 Authorization Server (`#[cfg(feature = "builtin-oauth-as")]`)
//!   with PKCE `S256`, CIMD, RFC 9207 `iss`, optional DCR (`POST /oauth/register`),
//!   `authorization_code` + single-use `refresh_token` rotation, and `ChaCha20-Poly1305`
//!   encrypted storage in `omni_oauth_as_tokens`.

use super::ProductionGatewayContext;
use crate::json::JsonValue;
use crate::logging::now_epoch_secs;
use crate::models::{constant_time_eq, generate_ulid};
use crate::server::auth::{validate_jwt_hs256, validate_jwt_oidc_jwks};
use crate::server::rest_api::parse_query_params;
use crate::storage::audit_log::hmac_sha256;
use std::collections::HashMap;

pub const GRANT_TYPE_JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
pub const CLIENT_ASSERTION_TYPE_JWT_BEARER: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4) / 3 + 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
    }
    out
}

fn base64url_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return Err("Invalid base64url character".to_string()),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(feature = "builtin-oauth-as")]
fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[cfg(feature = "builtin-oauth-as")]
fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("Odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hex_pair = std::str::from_utf8(&bytes[i..i + 2]).map_err(|_| "Invalid UTF-8")?;
        let val = u8::from_str_radix(hex_pair, 16).map_err(|_| "Invalid hex")?;
        out.push(val);
        i += 2;
    }
    Ok(out)
}

#[cfg(feature = "builtin-oauth-as")]
fn seal_chacha20_poly1305(key_material: &[u8], plaintext: &[u8]) -> Result<String, String> {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
    use ring::digest::{digest, SHA256};

    let key_digest = digest(&SHA256, key_material);
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_digest.as_ref())
        .map_err(|_| "Failed to initialize ChaCha20-Poly1305 key".to_string())?;
    let key = LessSafeKey::new(unbound);

    let mut nonce_bytes = [0u8; 12];
    crate::models::gather_entropy(&mut nonce_bytes);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(b"omni-oauth-as-v7"), &mut in_out)
        .map_err(|_| "ChaCha20-Poly1305 seal failed".to_string())?;

    let mut combined = Vec::with_capacity(12 + in_out.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&in_out);
    Ok(hex_encode(&combined))
}

#[cfg(feature = "builtin-oauth-as")]
fn open_chacha20_poly1305(key_material: &[u8], ciphertext_hex: &str) -> Result<Vec<u8>, String> {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
    use ring::digest::{digest, SHA256};

    let combined = hex_decode(ciphertext_hex)?;
    if combined.len() < 12 + 16 {
        return Err("Ciphertext too short".to_string());
    }
    let key_digest = digest(&SHA256, key_material);
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_digest.as_ref())
        .map_err(|_| "Failed to initialize ChaCha20-Poly1305 key".to_string())?;
    let key = LessSafeKey::new(unbound);

    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&combined[..12]);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = combined[12..].to_vec();
    let plain = key
        .open_in_place(nonce, Aad::from(b"omni-oauth-as-v7"), &mut in_out)
        .map_err(|_| "ChaCha20-Poly1305 authentication failed".to_string())?;
    Ok(plain.to_vec())
}

#[cfg(feature = "builtin-oauth-as")]
fn verify_pkce_s256(code_verifier: &str, expected_challenge: &str) -> bool {
    use ring::digest::{digest, SHA256};
    let h = digest(&SHA256, code_verifier.as_bytes());
    let computed = base64url_encode(h.as_ref());
    constant_time_eq(computed.as_bytes(), expected_challenge.as_bytes())
}

/// Signs an HS256 JWT access token consumable by `ProductionGatewayContext::authenticate()`.
pub fn mint_hs256_access_token(
    secret: &[u8],
    issuer: &str,
    subject: &str,
    scope: &str,
    role: &str,
    audience: Option<&str>,
    expires_in_secs: u64,
) -> String {
    let now = now_epoch_secs() as u64;
    let header = json!({"alg": "HS256", "typ": "JWT"});
    let mut claims = json!({
        "iss": issuer,
        "sub": subject,
        "scope": scope,
        "role": role,
        "iat": now as i64,
        "exp": (now + expires_in_secs) as i64,
        "jti": format!("at_{}", generate_ulid()),
    });
    if let Some(aud) = audience {
        if !aud.is_empty() {
            claims.insert("aud", JsonValue::from(aud));
        }
    }
    let h_b64 = base64url_encode(header.to_string_compact().as_bytes());
    let p_b64 = base64url_encode(claims.to_string_compact().as_bytes());
    let signing_input = format!("{}.{}", h_b64, p_b64);
    let sig = hmac_sha256(secret, signing_input.as_bytes());
    let s_b64 = base64url_encode(&sig);
    format!("{}.{}", signing_input, s_b64)
}

fn parse_token_params(body: &[u8]) -> HashMap<String, String> {
    let raw = String::from_utf8_lossy(body);
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        if let Ok(JsonValue::Object(map)) = JsonValue::parse(trimmed) {
            let mut out = HashMap::new();
            for (k, v) in map {
                if let Some(s) = v.as_str() {
                    out.insert(k, s.to_string());
                }
            }
            return out;
        }
    }
    parse_query_params(Some(trimmed))
}

#[cfg(feature = "builtin-oauth-as")]
fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

impl ProductionGatewayContext {
    pub(crate) fn oauth_signing_secret(&self) -> Vec<u8> {
        if let Some(ref s) = self.config.jwt_secret {
            if !s.is_empty() {
                return s.as_bytes().to_vec();
            }
        }
        if !self.config.auth_secret.is_empty() {
            return self.config.auth_secret.as_bytes().to_vec();
        }
        b"omni-mcp-dev-oauth-secret".to_vec()
    }

    pub(crate) fn oauth_issuer_url(&self) -> String {
        format!(
            "{}/oauth",
            self.config.public_base_url.trim_end_matches('/')
        )
    }

    /// `GET /.well-known/oauth-authorization-server` (RFC 8414).
    pub(crate) fn handle_oauth_as_metadata(&self) -> (u16, String, Vec<(String, String)>, Vec<u8>) {
        let base = self.config.public_base_url.trim_end_matches('/');
        let issuer = self.oauth_issuer_url();
        let mut grant_types = vec![JsonValue::from(GRANT_TYPE_JWT_BEARER)];
        if cfg!(feature = "builtin-oauth-as") {
            grant_types.push(JsonValue::from("authorization_code"));
            grant_types.push(JsonValue::from("refresh_token"));
        }

        let mut doc = json!({
            "issuer": issuer,
            "token_endpoint": format!("{}/oauth/token", base),
            "grant_types_supported": JsonValue::Array(grant_types),
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "private_key_jwt"],
            "scopes_supported": ["agent", "operator", "approver", "admin", "mcp:tools"],
            "client_id_metadata_document_supported": true,
            "authorization_response_iss_parameter_supported": true
        });
        if cfg!(feature = "builtin-oauth-as") {
            doc.insert(
                "authorization_endpoint",
                JsonValue::from(format!("{}/oauth/authorize", base)),
            );
            doc.insert("response_types_supported", json!(["code"]));
            if self.config.oauth_as_allow_dcr {
                doc.insert(
                    "registration_endpoint",
                    JsonValue::from(format!("{}/oauth/register", base)),
                );
            }
        }
        self.json_response(200, doc)
    }

    fn verify_token_client_auth(&self, params: &HashMap<String, String>) -> Result<String, String> {
        // Method 1: private_key_jwt (RFC 7523 §2.2)
        if let Some(assertion_type) = params.get("client_assertion_type") {
            if assertion_type == CLIENT_ASSERTION_TYPE_JWT_BEARER {
                let client_assertion = params
                    .get("client_assertion")
                    .map(|s| s.as_str())
                    .unwrap_or("");
                if client_assertion.is_empty() {
                    return Err("Missing client_assertion for private_key_jwt".to_string());
                }
                let secret = self.oauth_signing_secret();
                if let Ok(principal) = validate_jwt_hs256(client_assertion, &secret, None, None) {
                    return Ok(principal.id);
                }
                if let Some(ref jwks_uri) = self.config.oidc_jwks_uri {
                    if let Ok(principal) =
                        validate_jwt_oidc_jwks(client_assertion, jwks_uri, None, None)
                    {
                        return Ok(principal.id);
                    }
                }
                return Err("Invalid client_assertion signature".to_string());
            }
            return Err("Unsupported client_assertion_type".to_string());
        }

        // Method 2: client_secret_post
        let client_id = params.get("client_id").cloned().unwrap_or_default();
        let client_secret = params.get("client_secret").cloned().unwrap_or_default();
        if client_id.is_empty() || client_secret.is_empty() {
            return Err(
                "Client authentication required (client_secret_post or private_key_jwt)"
                    .to_string(),
            );
        }

        let configured_secret = self.oauth_signing_secret();
        if constant_time_eq(client_secret.as_bytes(), &configured_secret) {
            return Ok(client_id);
        }

        #[cfg(feature = "builtin-oauth-as")]
        {
            if let Some((ct, _exp)) = self
                .registry
                .get_oauth_as_token(&format!("dcr:{}", client_id))
            {
                if let Ok(plain) = open_chacha20_poly1305(&configured_secret, &ct) {
                    if let Ok(doc) = JsonValue::parse(&String::from_utf8_lossy(&plain)) {
                        if let Some(expected_sec) =
                            doc.get("client_secret").and_then(|v| v.as_str())
                        {
                            if constant_time_eq(client_secret.as_bytes(), expected_sec.as_bytes()) {
                                return Ok(client_id);
                            }
                        }
                    }
                }
            }
        }

        Err("Invalid client_secret".to_string())
    }

    /// `POST /oauth/token` — handles EMA/ID-JAG (`jwt-bearer`) always, plus
    /// `authorization_code` and `refresh_token` when `builtin-oauth-as` is enabled.
    pub(crate) fn handle_oauth_token(
        &self,
        body: &[u8],
    ) -> (u16, String, Vec<(String, String)>, Vec<u8>) {
        let params = parse_token_params(body);
        let grant_type = params.get("grant_type").map(|s| s.as_str()).unwrap_or("");
        match grant_type {
            GRANT_TYPE_JWT_BEARER => self.handle_jwt_bearer_grant(&params),
            #[cfg(feature = "builtin-oauth-as")]
            "authorization_code" => self.handle_auth_code_grant(&params),
            #[cfg(feature = "builtin-oauth-as")]
            "refresh_token" => self.handle_refresh_token_grant(&params),
            _ => self.json_response(
                400,
                json!({
                    "error": "unsupported_grant_type",
                    "error_description": format!("Grant type '{}' is not supported", grant_type)
                }),
            ),
        }
    }

    fn handle_jwt_bearer_grant(
        &self,
        params: &HashMap<String, String>,
    ) -> (u16, String, Vec<(String, String)>, Vec<u8>) {
        if let Err(msg) = self.verify_token_client_auth(params) {
            return self.json_response(
                401,
                json!({
                    "error": "invalid_client",
                    "error_description": msg
                }),
            );
        }

        let assertion = params.get("assertion").map(|s| s.as_str()).unwrap_or("");
        if assertion.is_empty() {
            return self.json_response(
                400,
                json!({
                    "error": "invalid_request",
                    "error_description": "Missing 'assertion' parameter for jwt-bearer grant"
                }),
            );
        }

        if self.config.ema_trusted_issuers.is_empty() {
            return self.json_response(
                401,
                json!({
                    "error": "invalid_grant",
                    "error_description": "No trusted EMA issuers configured (OMNI_EMA_TRUSTED_ISSUERS)"
                }),
            );
        }

        let parts: Vec<&str> = assertion.split('.').collect();
        if parts.len() != 3 {
            return self.json_response(
                400,
                json!({
                    "error": "invalid_grant",
                    "error_description": "Malformed JWT assertion"
                }),
            );
        }

        let claims_bytes = match base64url_decode(parts[1]) {
            Ok(b) => b,
            Err(_) => {
                return self.json_response(
                    400,
                    json!({
                        "error": "invalid_grant",
                        "error_description": "Malformed JWT assertion payload"
                    }),
                );
            }
        };
        let claims = match JsonValue::parse(&String::from_utf8_lossy(&claims_bytes)) {
            Ok(v) => v,
            Err(_) => {
                return self.json_response(
                    400,
                    json!({
                        "error": "invalid_grant",
                        "error_description": "Invalid JSON in assertion payload"
                    }),
                );
            }
        };

        let iss = claims
            .get("iss")
            .and_then(|v| v.as_str())
            .map(|s| s.trim_end_matches('/'))
            .unwrap_or("");
        let iss_trusted = self
            .config
            .ema_trusted_issuers
            .iter()
            .any(|allowed| allowed.trim_end_matches('/') == iss);
        if !iss_trusted {
            return self.json_response(
                401,
                json!({
                    "error": "invalid_grant",
                    "error_description": format!("Untrusted ID-JAG issuer '{}'", iss)
                }),
            );
        }

        // Verify cryptographic signature of the ID-JAG assertion
        let signing_secret = self.oauth_signing_secret();
        let principal = if let Ok(p) =
            validate_jwt_hs256(assertion, &signing_secret, Some(iss), None)
        {
            p
        } else if let Some(ref jwks_uri) = self.config.oidc_jwks_uri {
            match validate_jwt_oidc_jwks(assertion, jwks_uri, Some(iss), None) {
                Ok(p) => p,
                Err(_) => {
                    return self.json_response(
                        401,
                        json!({
                            "error": "invalid_grant",
                            "error_description": "ID-JAG assertion signature or claim validation failed"
                        }),
                    );
                }
            }
        } else {
            return self.json_response(
                401,
                json!({
                    "error": "invalid_grant",
                    "error_description": "ID-JAG assertion signature verification failed"
                }),
            );
        };

        let scope = params
            .get("scope")
            .cloned()
            .or_else(|| {
                claims
                    .get("scope")
                    .and_then(|v| v.as_str())
                    .map(String::from)
            })
            .unwrap_or_else(|| "agent".to_string());
        let resource = params.get("resource").map(|s| s.as_str());
        let role_str = match principal.role {
            crate::server::auth::AuthRole::Admin => "admin",
            crate::server::auth::AuthRole::Approver => "approver",
            crate::server::auth::AuthRole::Operator => "operator",
            crate::server::auth::AuthRole::Agent => "agent",
        };
        let access_token = mint_hs256_access_token(
            &signing_secret,
            &self.oauth_issuer_url(),
            &principal.id,
            &scope,
            role_str,
            resource,
            3600,
        );
        self.audit_store.record_invocation(
            &principal.id,
            "oauth.ema",
            "token_exchange",
            &json!({
                "iss": iss,
                "grant_type": GRANT_TYPE_JWT_BEARER,
                "scope": scope.clone(),
                "resource": resource.unwrap_or("")
            }),
            "success",
            0,
        );
        // Per RFC 7523 / EMA ID-JAG: issue access_token WITHOUT refresh_token
        self.json_response(
            200,
            json!({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": 3600i64,
                "scope": scope
            }),
        )
    }

    /// `GET /oauth/authorize` — Built-in OAuth 2.1 AS (PKCE S256 + CIMD + RFC 9207 `iss`).
    #[cfg(feature = "builtin-oauth-as")]
    pub(crate) fn handle_oauth_as_authorize(
        &self,
        query: &str,
    ) -> (u16, String, Vec<(String, String)>, Vec<u8>) {
        let q = parse_query_params(Some(query));
        let response_type = q.get("response_type").map(|s| s.as_str()).unwrap_or("");
        let client_id = q.get("client_id").cloned().unwrap_or_default();
        let redirect_uri = q.get("redirect_uri").cloned().unwrap_or_default();
        let code_challenge = q.get("code_challenge").cloned().unwrap_or_default();
        let code_challenge_method = q
            .get("code_challenge_method")
            .map(|s| s.as_str())
            .unwrap_or("");
        let state = q.get("state").cloned().unwrap_or_default();
        let scope = q
            .get("scope")
            .cloned()
            .unwrap_or_else(|| "agent".to_string());
        let subject = q
            .get("subject")
            .cloned()
            .unwrap_or_else(|| "oauth_user".to_string());

        if response_type != "code" {
            return self.json_response(
                400,
                json!({"error": "unsupported_response_type", "error_description": "Only response_type=code is supported"}),
            );
        }
        if client_id.is_empty() || redirect_uri.is_empty() {
            return self.json_response(
                400,
                json!({"error": "invalid_request", "error_description": "client_id and redirect_uri are required"}),
            );
        }
        if code_challenge.is_empty() || code_challenge_method != "S256" {
            return self.json_response(
                400,
                json!({"error": "invalid_request", "error_description": "PKCE S256 (code_challenge + code_challenge_method=S256) is strictly required"}),
            );
        }

        // Validate redirect_uri via CIMD if client_id is an HTTP(S) URL, or via DCR registry
        if client_id.starts_with("https://") || client_id.starts_with("http://") {
            match crate::server::auth::fetch_cimd_metadata(&client_id) {
                Ok(doc) => {
                    let allowed = doc
                        .get("redirect_uris")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .any(|u| u.as_str() == Some(redirect_uri.as_str()))
                        })
                        .unwrap_or(false);
                    if !allowed {
                        return self.json_response(
                            400,
                            json!({"error": "invalid_request", "error_description": "redirect_uri not listed in client CIMD metadata"}),
                        );
                    }
                }
                Err(e) => {
                    return self.json_response(
                        400,
                        json!({"error": "invalid_client", "error_description": format!("CIMD validation failed: {}", e)}),
                    );
                }
            }
        } else if let Some((ct, _)) = self
            .registry
            .get_oauth_as_token(&format!("dcr:{}", client_id))
        {
            let secret = self.oauth_signing_secret();
            if let Ok(plain) = open_chacha20_poly1305(&secret, &ct) {
                if let Ok(doc) = JsonValue::parse(&String::from_utf8_lossy(&plain)) {
                    let allowed = doc
                        .get("redirect_uris")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .any(|u| u.as_str() == Some(redirect_uri.as_str()))
                        })
                        .unwrap_or(false);
                    if !allowed {
                        return self.json_response(
                            400,
                            json!({"error": "invalid_request", "error_description": "redirect_uri not registered for DCR client"}),
                        );
                    }
                }
            }
        } else {
            let is_loopback_redirect = redirect_uri.starts_with("http://127.0.0.1:")
                || redirect_uri.starts_with("http://127.0.0.1/")
                || redirect_uri.starts_with("http://localhost:")
                || redirect_uri.starts_with("http://localhost/")
                || redirect_uri.starts_with("http://[::1]:")
                || redirect_uri.starts_with("http://[::1]/");
            if !is_loopback_redirect {
                return self.json_response(
                    400,
                    json!({"error": "invalid_client", "error_description": "Unregistered client_id may only use loopback redirect_uri; use CIMD HTTPS client_id or DCR"}),
                );
            }
        }

        let code = format!("ac_{}", generate_ulid());
        let now = now_epoch_secs();
        let expires_at = now + 300.0;
        let payload = json!({
            "kind": "auth_code",
            "client_id": client_id,
            "redirect_uri": redirect_uri.clone(),
            "code_challenge": code_challenge,
            "scope": scope,
            "subject": subject,
            "expires_at": expires_at,
        });
        let secret = self.oauth_signing_secret();
        let sealed = match seal_chacha20_poly1305(&secret, payload.to_string_compact().as_bytes()) {
            Ok(s) => s,
            Err(e) => return self.json_response(500, json!({"error": e})),
        };
        self.registry
            .save_oauth_as_token(&format!("code:{}", code), &sealed, expires_at);

        let sep = if redirect_uri.contains('?') { '&' } else { '?' };
        let issuer = self.oauth_issuer_url();
        let mut location = format!(
            "{}{}code={}&iss={}",
            redirect_uri,
            sep,
            percent_encode_component(&code),
            percent_encode_component(&issuer)
        );
        if !state.is_empty() {
            location.push_str(&format!("&state={}", percent_encode_component(&state)));
        }
        (
            302,
            "text/plain; charset=utf-8".to_string(),
            vec![("Location".to_string(), location)],
            b"Redirecting".to_vec(),
        )
    }

    /// `POST /oauth/register` — Dynamic Client Registration gated by `OMNI_OAUTH_AS_ALLOW_DCR=true`.
    #[cfg(feature = "builtin-oauth-as")]
    pub(crate) fn handle_oauth_as_register(
        &self,
        body: &[u8],
    ) -> (u16, String, Vec<(String, String)>, Vec<u8>) {
        if !self.config.oauth_as_allow_dcr {
            return self.json_response(
                403,
                json!({
                    "error": "access_denied",
                    "error_description": "Dynamic Client Registration is disabled (set OMNI_OAUTH_AS_ALLOW_DCR=true to enable)"
                }),
            );
        }
        let parsed = match JsonValue::parse(&String::from_utf8_lossy(body)) {
            Ok(v) => v,
            Err(_) => {
                return self.json_response(
                    400,
                    json!({"error": "invalid_client_metadata", "error_description": "Invalid JSON body"}),
                );
            }
        };
        let redirect_uris = match parsed.get("redirect_uris").and_then(|v| v.as_array()) {
            Some(arr) if !arr.is_empty() => arr.clone(),
            _ => {
                return self.json_response(
                    400,
                    json!({"error": "invalid_redirect_uri", "error_description": "redirect_uris must be a non-empty array"}),
                );
            }
        };
        let client_id = format!("cli_{}", generate_ulid());
        let client_secret = format!("sec_{}", generate_ulid());
        let record = json!({
            "client_id": client_id.clone(),
            "client_secret": client_secret.clone(),
            "redirect_uris": JsonValue::Array(redirect_uris.clone()),
            "token_endpoint_auth_method": "client_secret_post",
            "created_at": now_epoch_secs(),
        });
        let secret = self.oauth_signing_secret();
        let sealed = match seal_chacha20_poly1305(&secret, record.to_string_compact().as_bytes()) {
            Ok(s) => s,
            Err(e) => return self.json_response(500, json!({"error": e})),
        };
        self.registry.save_oauth_as_token(
            &format!("dcr:{}", client_id),
            &sealed,
            now_epoch_secs() + 86_400.0 * 365.0,
        );
        self.json_response(
            201,
            json!({
                "client_id": client_id,
                "client_secret": client_secret,
                "redirect_uris": JsonValue::Array(redirect_uris),
                "token_endpoint_auth_method": "client_secret_post"
            }),
        )
    }

    #[cfg(feature = "builtin-oauth-as")]
    fn handle_auth_code_grant(
        &self,
        params: &HashMap<String, String>,
    ) -> (u16, String, Vec<(String, String)>, Vec<u8>) {
        let code = params.get("code").map(|s| s.as_str()).unwrap_or("");
        let code_verifier = params
            .get("code_verifier")
            .map(|s| s.as_str())
            .unwrap_or("");
        let client_id = params.get("client_id").map(|s| s.as_str()).unwrap_or("");
        let redirect_uri = params.get("redirect_uri").map(|s| s.as_str()).unwrap_or("");
        if code.is_empty() || code_verifier.is_empty() || client_id.is_empty() {
            return self.json_response(
                400,
                json!({"error": "invalid_request", "error_description": "code, code_verifier, and client_id are required"}),
            );
        }

        let Some((ct, expires_at)) = self
            .registry
            .delete_oauth_as_token(&format!("code:{}", code))
        else {
            return self.json_response(
                400,
                json!({"error": "invalid_grant", "error_description": "Authorization code not found or already consumed"}),
            );
        };
        if now_epoch_secs() > expires_at {
            return self.json_response(
                400,
                json!({"error": "invalid_grant", "error_description": "Authorization code expired"}),
            );
        }
        let secret = self.oauth_signing_secret();
        let plain = match open_chacha20_poly1305(&secret, &ct) {
            Ok(p) => p,
            Err(_) => {
                return self.json_response(
                    400,
                    json!({"error": "invalid_grant", "error_description": "Authorization code integrity check failed"}),
                );
            }
        };
        let rec = match JsonValue::parse(&String::from_utf8_lossy(&plain)) {
            Ok(v) => v,
            Err(_) => {
                return self.json_response(400, json!({"error": "invalid_grant"}));
            }
        };
        if rec.get("client_id").and_then(|v| v.as_str()) != Some(client_id) {
            return self.json_response(
                400,
                json!({"error": "invalid_grant", "error_description": "client_id mismatch"}),
            );
        }
        if redirect_uri.is_empty()
            || rec.get("redirect_uri").and_then(|v| v.as_str()) != Some(redirect_uri)
        {
            return self.json_response(
                400,
                json!({"error": "invalid_grant", "error_description": "redirect_uri missing or mismatch"}),
            );
        }
        let challenge = rec
            .get("code_challenge")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !verify_pkce_s256(code_verifier, challenge) {
            return self.json_response(
                400,
                json!({"error": "invalid_grant", "error_description": "PKCE S256 verification failed"}),
            );
        }

        let scope = rec
            .get("scope")
            .and_then(|v| v.as_str())
            .unwrap_or("agent")
            .to_string();
        let subject = rec
            .get("subject")
            .and_then(|v| v.as_str())
            .unwrap_or("oauth_user")
            .to_string();
        let access_token = mint_hs256_access_token(
            &secret,
            &self.oauth_issuer_url(),
            &subject,
            &scope,
            "agent",
            params.get("resource").map(|s| s.as_str()),
            3600,
        );
        let refresh_token = format!("rt_{}", generate_ulid());
        let rt_exp = now_epoch_secs() + 86_400.0 * 30.0;
        let rt_rec = json!({
            "kind": "refresh_token",
            "client_id": client_id,
            "subject": subject,
            "scope": scope.clone(),
            "expires_at": rt_exp,
        });
        if let Ok(sealed_rt) =
            seal_chacha20_poly1305(&secret, rt_rec.to_string_compact().as_bytes())
        {
            self.registry
                .save_oauth_as_token(&format!("rt:{}", refresh_token), &sealed_rt, rt_exp);
        }

        self.json_response(
            200,
            json!({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": 3600i64,
                "refresh_token": refresh_token,
                "scope": scope
            }),
        )
    }

    #[cfg(feature = "builtin-oauth-as")]
    fn handle_refresh_token_grant(
        &self,
        params: &HashMap<String, String>,
    ) -> (u16, String, Vec<(String, String)>, Vec<u8>) {
        let rt = params
            .get("refresh_token")
            .map(|s| s.as_str())
            .unwrap_or("");
        let client_id = params.get("client_id").map(|s| s.as_str()).unwrap_or("");
        if rt.is_empty() {
            return self.json_response(
                400,
                json!({"error": "invalid_request", "error_description": "refresh_token is required"}),
            );
        }
        // Single-use refresh token rotation: atomically delete old token
        let Some((ct, expires_at)) = self.registry.delete_oauth_as_token(&format!("rt:{}", rt))
        else {
            return self.json_response(
                400,
                json!({"error": "invalid_grant", "error_description": "Refresh token invalid or already rotated"}),
            );
        };
        if now_epoch_secs() > expires_at {
            return self.json_response(
                400,
                json!({"error": "invalid_grant", "error_description": "Refresh token expired"}),
            );
        }
        let secret = self.oauth_signing_secret();
        let plain = match open_chacha20_poly1305(&secret, &ct) {
            Ok(p) => p,
            Err(_) => return self.json_response(400, json!({"error": "invalid_grant"})),
        };
        let rec = match JsonValue::parse(&String::from_utf8_lossy(&plain)) {
            Ok(v) => v,
            Err(_) => return self.json_response(400, json!({"error": "invalid_grant"})),
        };
        if !client_id.is_empty() && rec.get("client_id").and_then(|v| v.as_str()) != Some(client_id)
        {
            return self.json_response(
                400,
                json!({"error": "invalid_grant", "error_description": "client_id mismatch"}),
            );
        }

        let scope = rec
            .get("scope")
            .and_then(|v| v.as_str())
            .unwrap_or("agent")
            .to_string();
        let subject = rec
            .get("subject")
            .and_then(|v| v.as_str())
            .unwrap_or("oauth_user")
            .to_string();
        let orig_client = rec
            .get("client_id")
            .and_then(|v| v.as_str())
            .unwrap_or(client_id)
            .to_string();
        let access_token = mint_hs256_access_token(
            &secret,
            &self.oauth_issuer_url(),
            &subject,
            &scope,
            "agent",
            params.get("resource").map(|s| s.as_str()),
            3600,
        );
        let new_rt = format!("rt_{}", generate_ulid());
        let new_exp = now_epoch_secs() + 86_400.0 * 30.0;
        let new_rec = json!({
            "kind": "refresh_token",
            "client_id": orig_client,
            "subject": subject,
            "scope": scope.clone(),
            "expires_at": new_exp,
        });
        if let Ok(sealed) = seal_chacha20_poly1305(&secret, new_rec.to_string_compact().as_bytes())
        {
            self.registry
                .save_oauth_as_token(&format!("rt:{}", new_rt), &sealed, new_exp);
        }

        self.json_response(
            200,
            json!({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": 3600i64,
                "refresh_token": new_rt,
                "scope": scope
            }),
        )
    }
}
