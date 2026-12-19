//! Cryptographically Verified VFS Mutation Approvals (P0-2).
//!
//! Issues and verifies single-use, time-bounded, argument-bound HMAC-SHA256 tokens:
//!   `v1.<expires_epoch>.<nonce_ulid>.<subject>.<hmac_sha256_hex>`
//!
//! Signing payload:
//!   `omni-vfs-approve:v1:<scope_label>:<tool_name>:<canonical_args_sha256>:<subject>:<expires_epoch>:<nonce_ulid>`
//!
//! Args are recursively key-sorted with top-level `_approval_token` and `_projection` stripped
//! before SHA-256 hashing. Key precedence:
//!   `OMNI_VFS_APPROVAL_SECRET` -> `OMNI_AUTH_SECRET` -> `continuation_key()`.

use crate::json::JsonValue;
use crate::logging::now_epoch_secs;
use crate::models::{constant_time_eq, continuation_key, generate_ulid};
use crate::storage::audit_log::{hmac_sha256_hex, sha256_hex};
use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;

/// Maximum number of consumed single-use approval nonces retained in memory per backend.
pub const VFS_APPROVAL_REPLAY_CACHE_MAX: usize = 10_000;
/// Default TTL (seconds) for VFS mutation approval tokens.
pub const DEFAULT_VFS_APPROVAL_TTL_SEC: u64 = 120;
/// Maximum allowed TTL (seconds) for VFS mutation approval tokens (24 hours).
pub const MAX_VFS_APPROVAL_TTL_SEC: u64 = 86_400;

fn canonicalize_json(val: &JsonValue, strip_top_level_private: bool) -> JsonValue {
    match val {
        JsonValue::Object(entries) => {
            let mut sorted: Vec<(String, JsonValue)> = entries
                .iter()
                .filter(|(k, _)| {
                    if strip_top_level_private {
                        k != "_approval_token" && k != "_projection"
                    } else {
                        true
                    }
                })
                .map(|(k, v)| (k.clone(), canonicalize_json(v, false)))
                .collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            JsonValue::Object(sorted)
        }
        JsonValue::Array(arr) => {
            JsonValue::Array(arr.iter().map(|v| canonicalize_json(v, false)).collect())
        }
        other => other.clone(),
    }
}

/// Computes the canonical SHA-256 hex digest of tool arguments after recursively sorting
/// object keys and stripping top-level `_approval_token` and `_projection`.
pub fn canonical_args_sha256(args: &JsonValue) -> String {
    let normalized = if args.is_object() {
        canonicalize_json(args, true)
    } else {
        JsonValue::object()
    };
    sha256_hex(normalized.to_string_compact().as_bytes())
}

/// Normalizes a VFS tool path (e.g. `/tools/accounting_refund`, `tools/accounting_refund`,
/// or `accounting_refund`) into the canonical tool name (`accounting_refund`).
pub fn normalize_vfs_tool_name(tool_path: &str) -> &str {
    let trimmed = tool_path.trim().trim_start_matches('/');
    trimmed.strip_prefix("tools/").unwrap_or(trimmed)
}

fn validate_signing_segment(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{field} cannot be empty"));
    }
    if value
        .chars()
        .any(|c| c == ':' || c.is_whitespace() || c.is_control())
    {
        return Err(format!(
            "Invalid {field} '{}': ':' and whitespace/control characters are forbidden",
            value
        ));
    }
    Ok(())
}

fn validate_subject(raw: Option<&str>) -> Result<String, String> {
    let subj = raw.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("*");
    if subj
        .chars()
        .any(|c| c == ':' || c.is_whitespace() || c.is_control())
    {
        return Err(format!(
            "Invalid approval subject '{}': ':' and whitespace/control characters are forbidden",
            subj
        ));
    }
    Ok(subj.to_string())
}

fn validate_nonce(nonce: &str) -> Result<(), String> {
    if nonce.is_empty()
        || nonce.len() > 64
        || !nonce
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("APPROVAL_INVALID: malformed approval token nonce".to_string());
    }
    Ok(())
}

/// Metadata returned when issuing a signed VFS mutation approval token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedVfsApproval {
    pub token: String,
    pub scope_label: String,
    pub tool_name: String,
    pub args_sha256: String,
    pub subject: String,
    pub expires_at: u64,
    pub nonce: String,
}

/// Metadata returned when verifying and consuming a signed VFS mutation approval token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedVfsApproval {
    pub expires_at: u64,
    pub nonce: String,
    pub subject: String,
    pub args_sha256: String,
}

#[derive(Default)]
struct ReplayCacheState {
    order: VecDeque<(String, u64)>,
    seen: HashSet<String>,
}

/// Bounded FIFO single-use nonce replay cache (default capacity: 10,000 entries).
pub struct VfsApprovalReplayCache {
    max_entries: usize,
    state: Mutex<ReplayCacheState>,
}

impl Default for VfsApprovalReplayCache {
    fn default() -> Self {
        Self::with_capacity(VFS_APPROVAL_REPLAY_CACHE_MAX)
    }
}

impl VfsApprovalReplayCache {
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            state: Mutex::new(ReplayCacheState::default()),
        }
    }

    pub fn len(&self) -> usize {
        self.state.lock().unwrap().seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Atomically checks that `nonce` has not been used before and inserts it into the
    /// bounded cache, pruning expired front entries and enforcing `max_entries`.
    pub fn check_and_consume(
        &self,
        nonce: &str,
        expires_at: u64,
        now_epoch: u64,
    ) -> Result<(), String> {
        let mut guard = self.state.lock().unwrap();
        if guard.seen.contains(nonce) {
            return Err(
                "APPROVAL_REPLAYED: approval token nonce has already been consumed".to_string(),
            );
        }
        // Opportunistically prune already-expired entries from the front of the FIFO queue.
        while let Some((_, front_exp)) = guard.order.front() {
            if *front_exp <= now_epoch {
                if let Some((old_nonce, _)) = guard.order.pop_front() {
                    guard.seen.remove(&old_nonce);
                }
            } else {
                break;
            }
        }
        // If still at capacity (e.g. a long-TTL token sits at the front behind many expired
        // short-TTL tokens), sweep ALL expired entries before evicting any still-valid nonce.
        if guard.seen.len() >= self.max_entries {
            let mut retained = VecDeque::with_capacity(guard.order.len());
            while let Some((n, exp)) = guard.order.pop_front() {
                if exp <= now_epoch {
                    guard.seen.remove(&n);
                } else {
                    retained.push_back((n, exp));
                }
            }
            guard.order = retained;
        }
        // Enforce hard capacity bound if all retained entries are still unexpired:
        // evict the entry with the soonest expiry (FIFO tie-break) to minimize replay window.
        while guard.seen.len() >= self.max_entries {
            if let Some((min_idx, _)) = guard
                .order
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, exp))| *exp)
            {
                if let Some((old_nonce, _)) = guard.order.remove(min_idx) {
                    guard.seen.remove(&old_nonce);
                }
            } else {
                guard.seen.clear();
                break;
            }
        }
        guard.seen.insert(nonce.to_string());
        guard.order.push_back((nonce.to_string(), expires_at));
        Ok(())
    }
}

/// HMAC-SHA256 signer & verifier for single-use VFS mutation approval tokens.
#[derive(Clone)]
pub struct VfsApprovalSigner {
    secret: String,
}

impl VfsApprovalSigner {
    /// Creates a signer using an explicit shared secret.
    pub fn with_secret(secret: impl Into<String>) -> Self {
        Self {
            secret: secret.into(),
        }
    }

    /// Resolves the signing secret using precedence:
    /// `OMNI_VFS_APPROVAL_SECRET` -> `OMNI_AUTH_SECRET` -> `config_auth_secret` -> `continuation_key()`.
    pub fn from_env_or_config(config_auth_secret: Option<&str>) -> Self {
        if let Ok(s) = std::env::var("OMNI_VFS_APPROVAL_SECRET") {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Self {
                    secret: trimmed.to_string(),
                };
            }
        }
        if let Ok(s) = std::env::var("OMNI_AUTH_SECRET") {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Self {
                    secret: trimmed.to_string(),
                };
            }
        }
        if let Some(cfg_secret) = config_auth_secret {
            let trimmed = cfg_secret.trim();
            if !trimmed.is_empty() {
                return Self {
                    secret: trimmed.to_string(),
                };
            }
        }
        Self {
            secret: continuation_key().to_string(),
        }
    }

    /// Resolves the signing secret using `OMNI_VFS_APPROVAL_SECRET` -> `OMNI_AUTH_SECRET` -> `continuation_key()`.
    pub fn from_env() -> Self {
        Self::from_env_or_config(None)
    }

    /// Resolves a signer strictly from shared-secret environment variables
    /// (`OMNI_VFS_APPROVAL_SECRET` or `OMNI_AUTH_SECRET`) without falling back to an
    /// ephemeral per-process `continuation_key()`.
    pub fn from_env_strict() -> Option<Self> {
        if let Ok(s) = std::env::var("OMNI_VFS_APPROVAL_SECRET") {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(Self {
                    secret: trimmed.to_string(),
                });
            }
        }
        if let Ok(s) = std::env::var("OMNI_AUTH_SECRET") {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(Self {
                    secret: trimmed.to_string(),
                });
            }
        }
        None
    }

    /// Issues a signed approval token valid for `ttl_sec` seconds from now.
    pub fn issue(
        &self,
        scope_label: &str,
        tool_name: &str,
        args: &JsonValue,
        subject: Option<&str>,
        ttl_sec: u64,
    ) -> Result<IssuedVfsApproval, String> {
        if ttl_sec == 0 || ttl_sec > MAX_VFS_APPROVAL_TTL_SEC {
            return Err(format!(
                "ttl_sec must be between 1 and {} seconds",
                MAX_VFS_APPROVAL_TTL_SEC
            ));
        }
        let now = now_epoch_secs() as u64;
        let expires_at = now.saturating_add(ttl_sec);
        self.issue_at(scope_label, tool_name, args, subject, expires_at, None)
    }

    /// Issues a signed approval token with explicit expiration epoch and optional nonce.
    pub fn issue_at(
        &self,
        scope_label: &str,
        tool_name: &str,
        args: &JsonValue,
        subject: Option<&str>,
        expires_at: u64,
        nonce_override: Option<&str>,
    ) -> Result<IssuedVfsApproval, String> {
        if self.secret.is_empty() {
            return Err("VfsApprovalSigner secret cannot be empty".to_string());
        }
        let scope_trimmed = scope_label.trim();
        let tool_trimmed = normalize_vfs_tool_name(tool_name);
        validate_signing_segment("scope_label", scope_trimmed)?;
        validate_signing_segment("tool_name", tool_trimmed)?;
        let subj = validate_subject(subject)?;
        let nonce = match nonce_override {
            Some(n) => {
                validate_nonce(n)?;
                n.to_string()
            }
            None => generate_ulid(),
        };
        let args_hash = canonical_args_sha256(args);
        let signing_input = format!(
            "omni-vfs-approve:v1:{}:{}:{}:{}:{}:{}",
            scope_trimmed, tool_trimmed, args_hash, subj, expires_at, nonce
        );
        let mac_hex = hmac_sha256_hex(self.secret.as_bytes(), signing_input.as_bytes());
        let token = format!("v1.{}.{}.{}.{}", expires_at, nonce, subj, mac_hex);
        Ok(IssuedVfsApproval {
            token,
            scope_label: scope_trimmed.to_string(),
            tool_name: tool_trimmed.to_string(),
            args_sha256: args_hash,
            subject: subj,
            expires_at,
            nonce,
        })
    }

    /// Verifies and consumes a single-use approval token against the current wall-clock time.
    pub fn verify(
        &self,
        token: &str,
        scope_label: &str,
        tool_name: &str,
        args: &JsonValue,
        expected_actor: Option<&str>,
        replay_cache: &VfsApprovalReplayCache,
    ) -> Result<VerifiedVfsApproval, String> {
        let now = now_epoch_secs() as u64;
        self.verify_at(
            token,
            scope_label,
            tool_name,
            args,
            expected_actor,
            now,
            replay_cache,
        )
    }

    /// Verifies and consumes a single-use approval token at explicit `now_epoch`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_at(
        &self,
        token: &str,
        scope_label: &str,
        tool_name: &str,
        args: &JsonValue,
        expected_actor: Option<&str>,
        now_epoch: u64,
        replay_cache: &VfsApprovalReplayCache,
    ) -> Result<VerifiedVfsApproval, String> {
        let trimmed = token.trim();
        let after_ver = trimmed.strip_prefix("v1.").ok_or_else(|| {
            "APPROVAL_INVALID: approval token must use 'v1.<expires>.<nonce>.<subject>.<hmac>' format"
                .to_string()
        })?;
        let (expires_str, rest) = after_ver
            .split_once('.')
            .ok_or_else(|| "APPROVAL_INVALID: malformed approval token".to_string())?;
        let (nonce, rest) = rest
            .split_once('.')
            .ok_or_else(|| "APPROVAL_INVALID: malformed approval token".to_string())?;
        let (subject, mac_hex) = rest
            .rsplit_once('.')
            .ok_or_else(|| "APPROVAL_INVALID: malformed approval token".to_string())?;

        let expires_at: u64 = expires_str
            .parse()
            .map_err(|_| "APPROVAL_INVALID: invalid expiration timestamp".to_string())?;
        validate_nonce(nonce)?;
        if subject.is_empty()
            || subject
                .chars()
                .any(|c| c == ':' || c.is_whitespace() || c.is_control())
        {
            return Err("APPROVAL_INVALID: invalid approval subject".to_string());
        }
        if mac_hex.len() != 64 || !mac_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("APPROVAL_INVALID: invalid approval MAC encoding".to_string());
        }

        if now_epoch >= expires_at {
            return Err(format!(
                "APPROVAL_EXPIRED: approval token expired at epoch {}",
                expires_at
            ));
        }

        if subject != "*" {
            match expected_actor {
                Some(actor) if actor == subject => {}
                Some(actor) => {
                    return Err(format!(
                        "APPROVAL_SUBJECT_MISMATCH: approval token is bound to '{}', not '{}'",
                        subject, actor
                    ));
                }
                None => {
                    return Err(format!(
                        "APPROVAL_SUBJECT_MISMATCH: approval token requires bound principal '{}'",
                        subject
                    ));
                }
            }
        }

        if self.secret.is_empty() {
            return Err("APPROVAL_INVALID: approval verifier secret cannot be empty".to_string());
        }
        let scope_trimmed = scope_label.trim();
        let tool_trimmed = normalize_vfs_tool_name(tool_name);
        validate_signing_segment("scope_label", scope_trimmed)
            .map_err(|e| format!("APPROVAL_INVALID: {e}"))?;
        validate_signing_segment("tool_name", tool_trimmed)
            .map_err(|e| format!("APPROVAL_INVALID: {e}"))?;
        let args_hash = canonical_args_sha256(args);
        let signing_input = format!(
            "omni-vfs-approve:v1:{}:{}:{}:{}:{}:{}",
            scope_trimmed, tool_trimmed, args_hash, subject, expires_at, nonce
        );
        let expected_mac = hmac_sha256_hex(self.secret.as_bytes(), signing_input.as_bytes());
        let provided_lower = mac_hex.to_ascii_lowercase();
        if !constant_time_eq(expected_mac.as_bytes(), provided_lower.as_bytes()) {
            return Err(
                "APPROVAL_INVALID: signature verification failed (wrong secret, scope, tool, or arguments)"
                    .to_string(),
            );
        }

        // Only consume nonce after signature, expiry, and subject checks succeed so forged
        // requests cannot pollute or evict legitimate entries from the replay cache.
        replay_cache.check_and_consume(nonce, expires_at, now_epoch)?;

        Ok(VerifiedVfsApproval {
            expires_at,
            nonce: nonce.to_string(),
            subject: subject.to_string(),
            args_sha256: args_hash,
        })
    }
}
