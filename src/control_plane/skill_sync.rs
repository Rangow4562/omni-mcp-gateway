//! Automated Git & OCI Distribution v1.1 Skill / Playbook Sync Engine (`v7.5.0`, P2-10).
//!
//! Piggybacks on `AutoSyncScheduler::tick` so periodic synchronization works identically
//! with and without the `async-runtime` Cargo feature, with zero external Cargo crates:
//! - **Git**: Arg-array `Command::new("git")` (`--depth=1 --single-branch`, `GIT_TERMINAL_PROMPT=0`,
//!   SSRF-validated via `validate_upstream_url_and_resolve`), diffs `HEAD` rev, ingests `*/SKILL.md`
//!   via `SkillEngine::publish_from_dir`, and publishes `"skills.saved"`.
//! - **OCI v1.1**: Native pure-Rust client over `http_blob_exchange` supporting `401 WWW-Authenticate:
//!   Bearer` challenge-response, `Docker-Content-Digest` change detection, layer SHA-256 verification,
//!   cross-origin `302`/`307` redirect `Authorization` stripping, JSON/per-file skill layers, and
//!   pure-Rust RFC 1951/1952 `.tar.gz` / `.tar` extraction with strict path-traversal rejection.

use crate::json::JsonValue;
use crate::models::{
    generate_ulid, SkillFileEntry, SkillRecord, SKILL_MAX_FILES, SKILL_MAX_TOTAL_BYTES,
};
use crate::server::ProductionGatewayContext;
use crate::storage::audit_log::sha256_hex;
use crate::storage::http_blob_exchange_ssrf_checked;
use crate::upstream::http::validate_upstream_url_and_resolve;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, RwLock};

const MAX_GUNZIP_BYTES: usize = 32 * 1024 * 1024;
const MAX_OCI_REDIRECTS: usize = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SkillSyncSourceKind {
    Git,
    Oci,
}

impl SkillSyncSourceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SkillSyncSourceKind::Git => "git",
            SkillSyncSourceKind::Oci => "oci",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "git" => Some(SkillSyncSourceKind::Git),
            "oci" => Some(SkillSyncSourceKind::Oci),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SkillSyncSource {
    pub id: String,
    pub kind: SkillSyncSourceKind,
    pub url: String,
    pub branch: Option<String>,
    pub subdir: Option<String>,
    pub slug_override: Option<String>,
    pub group_slug: Option<String>,
    pub server_scope: Option<String>,
    pub interval_sec: u64,
    pub auth_token: Option<String>,
    pub enabled: bool,
    pub allow_loopback: bool,
    pub last_revision: Option<String>,
    pub last_synced_at: Option<f64>,
    pub last_error: Option<String>,
}

impl SkillSyncSource {
    pub fn to_json(&self) -> JsonValue {
        json!({
            "id": self.id.clone(),
            "kind": self.kind.as_str(),
            "url": self.url.clone(),
            "branch": self.branch.as_ref().map(|s| JsonValue::from(s.as_str())).unwrap_or(JsonValue::Null),
            "subdir": self.subdir.as_ref().map(|s| JsonValue::from(s.as_str())).unwrap_or(JsonValue::Null),
            "slug_override": self.slug_override.as_ref().map(|s| JsonValue::from(s.as_str())).unwrap_or(JsonValue::Null),
            "group_slug": self.group_slug.as_ref().map(|s| JsonValue::from(s.as_str())).unwrap_or(JsonValue::Null),
            "server_scope": self.server_scope.as_ref().map(|s| JsonValue::from(s.as_str())).unwrap_or(JsonValue::Null),
            "interval_sec": self.interval_sec as i64,
            "has_auth_token": self.auth_token.as_ref().map(|s| !s.is_empty()).unwrap_or(false),
            "enabled": self.enabled,
            "allow_loopback": self.allow_loopback,
            "last_revision": self.last_revision.as_ref().map(|s| JsonValue::from(s.as_str())).unwrap_or(JsonValue::Null),
            "last_synced_at": self.last_synced_at.map(JsonValue::from).unwrap_or(JsonValue::Null),
            "last_error": self.last_error.as_ref().map(|s| JsonValue::from(s.as_str())).unwrap_or(JsonValue::Null)
        })
    }

    pub fn from_json(val: &JsonValue) -> Result<Self, String> {
        let kind_str = val
            .get("kind")
            .or_else(|| val.get("type"))
            .and_then(|v| v.as_str())
            .unwrap_or("oci");
        let kind = SkillSyncSourceKind::from_str(kind_str).ok_or_else(|| {
            format!(
                "Invalid skill sync source kind '{}': expected 'git' or 'oci'",
                kind_str
            )
        })?;
        let url = val
            .get("url")
            .or_else(|| val.get("reference"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Field 'url' is required for SkillSyncSource".to_string())?
            .to_string();
        if url.starts_with('-') {
            return Err("Invalid skill sync source URL: cannot start with '-'".to_string());
        }
        let id = val
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("src_{}", generate_ulid()));
        let opt_str = |k: &str| {
            val.get(k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        };
        let branch = opt_str("branch");
        if let Some(ref b) = branch {
            if b.starts_with('-') || b.contains("..") || b.contains('\0') {
                return Err(format!("Invalid git branch name '{}'", b));
            }
        }
        let subdir = opt_str("subdir");
        if let Some(ref sd) = subdir {
            validate_safe_rel_path(sd)?;
        }
        let interval_sec = val
            .get("interval_sec")
            .and_then(|v| v.as_i64())
            .filter(|&n| n >= 0)
            .map(|n| n as u64)
            .unwrap_or(300);
        let enabled = val.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
        let allow_loopback = val
            .get("allow_loopback")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Ok(Self {
            id,
            kind,
            url,
            branch,
            subdir,
            slug_override: opt_str("slug_override"),
            group_slug: opt_str("group_slug"),
            server_scope: opt_str("server_scope"),
            interval_sec,
            auth_token: opt_str("auth_token"),
            enabled,
            allow_loopback,
            last_revision: opt_str("last_revision"),
            last_synced_at: val.get("last_synced_at").and_then(|v| v.as_f64()),
            last_error: opt_str("last_error"),
        })
    }

    fn resolved_auth_token(&self) -> Option<String> {
        let raw = self.auth_token.as_deref()?.trim();
        if raw.is_empty() {
            return None;
        }
        if let Some(env_name) = raw.strip_prefix("{env:").and_then(|s| s.strip_suffix('}')) {
            std::env::var(env_name)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else {
            Some(raw.to_string())
        }
    }
}

#[derive(Clone, Debug)]
pub struct SkillSyncOutcome {
    pub source_id: String,
    pub changed: bool,
    pub revision: Option<String>,
    pub skills_published: Vec<String>,
    pub skipped_unchanged: bool,
}

impl SkillSyncOutcome {
    pub fn to_json(&self) -> JsonValue {
        json!({
            "source_id": self.source_id.clone(),
            "changed": self.changed,
            "revision": self.revision.as_ref().map(|s| JsonValue::from(s.as_str())).unwrap_or(JsonValue::Null),
            "skills_published": JsonValue::Array(
                self.skills_published.iter().map(|s| JsonValue::from(s.as_str())).collect()
            ),
            "skipped_unchanged": self.skipped_unchanged
        })
    }
}

#[derive(Clone, Default)]
pub struct SkillSyncRegistry {
    sources: Arc<RwLock<Vec<SkillSyncSource>>>,
}

impl SkillSyncRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads initial skill sync sources from `OMNI_SKILL_SYNC_SOURCES` JSON array env var.
    pub fn from_env() -> Self {
        let reg = Self::new();
        if let Ok(raw) = std::env::var("OMNI_SKILL_SYNC_SOURCES") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                match JsonValue::parse(trimmed) {
                    Ok(JsonValue::Array(items)) => {
                        for item in items {
                            match SkillSyncSource::from_json(&item) {
                                Ok(src) => {
                                    let _ = reg.upsert(src);
                                }
                                Err(e) => {
                                    eprintln!(
                                        "[!] Skipping invalid OMNI_SKILL_SYNC_SOURCES entry: {}",
                                        e
                                    );
                                }
                            }
                        }
                    }
                    Ok(_) => eprintln!("[!] OMNI_SKILL_SYNC_SOURCES must be a JSON array"),
                    Err(e) => eprintln!("[!] Failed to parse OMNI_SKILL_SYNC_SOURCES: {}", e),
                }
            }
        }
        reg
    }

    pub fn list(&self) -> Vec<SkillSyncSource> {
        self.sources.read().unwrap().clone()
    }

    pub fn get(&self, id: &str) -> Option<SkillSyncSource> {
        self.sources
            .read()
            .unwrap()
            .iter()
            .find(|s| s.id == id)
            .cloned()
    }

    pub fn upsert(&self, source: SkillSyncSource) -> Result<SkillSyncSource, String> {
        let mut guard = self.sources.write().unwrap();
        if let Some(existing) = guard.iter_mut().find(|s| s.id == source.id) {
            *existing = source.clone();
        } else {
            guard.push(source.clone());
        }
        Ok(source)
    }

    pub fn delete(&self, id: &str) -> Option<SkillSyncSource> {
        let mut guard = self.sources.write().unwrap();
        let pos = guard.iter().position(|s| s.id == id)?;
        Some(guard.remove(pos))
    }

    pub fn record_outcome(
        &self,
        id: &str,
        revision: Option<String>,
        synced_at: f64,
        last_error: Option<String>,
    ) {
        let mut guard = self.sources.write().unwrap();
        if let Some(src) = guard.iter_mut().find(|s| s.id == id) {
            if let Some(rev) = revision {
                src.last_revision = Some(rev);
            }
            src.last_synced_at = Some(synced_at);
            src.last_error = last_error;
        }
    }
}

/// Synchronizes a single Git or OCI skill source against `ctx` and updates source sync state.
pub fn sync_skill_source(
    ctx: &ProductionGatewayContext,
    source: &SkillSyncSource,
    now: f64,
) -> Result<SkillSyncOutcome, String> {
    let allow_loopback = source.allow_loopback || ctx.config.allow_loopback_upstream;
    let res = match source.kind {
        SkillSyncSourceKind::Git => sync_git_source(ctx, source, allow_loopback),
        SkillSyncSourceKind::Oci => sync_oci_source(ctx, source, allow_loopback),
    };
    match &res {
        Ok(outcome) => {
            ctx.skill_sync_sources
                .record_outcome(&source.id, outcome.revision.clone(), now, None);
        }
        Err(err) => {
            ctx.skill_sync_sources
                .record_outcome(&source.id, None, now, Some(err.clone()));
            ctx.event_bus.publish(
                "skills.sync_error",
                json!({
                    "source_id": source.id.clone(),
                    "kind": source.kind.as_str(),
                    "error": err.clone(),
                    "timestamp": now
                }),
            );
        }
    }
    res
}

// ============================================================================
// Git Skill Sync (Arg-Array subprocess + SSRF validation)
// ============================================================================

fn apply_git_hardening_env(cmd: &mut Command, auth_token: Option<&str>, allow_loopback: bool) {
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    let mut cfgs: Vec<(&str, String)> = vec![
        ("protocol.file.allow", "never".to_string()),
        ("core.symlinks", "false".to_string()),
    ];
    if allow_loopback {
        // Ensure loopback Git repositories bypass external HTTP_PROXY / HTTPS_PROXY settings
        let existing_no_proxy = std::env::var("NO_PROXY")
            .or_else(|_| std::env::var("no_proxy"))
            .unwrap_or_default();
        let merged = if existing_no_proxy.trim().is_empty() {
            "127.0.0.1,localhost,::1".to_string()
        } else {
            format!("{},127.0.0.1,localhost,::1", existing_no_proxy)
        };
        cmd.env("NO_PROXY", &merged);
        cmd.env("no_proxy", &merged);
    }
    if let Some(raw_tok) = auth_token {
        let trimmed = raw_tok.trim();
        if !trimmed.is_empty() && !trimmed.contains('\r') && !trimmed.contains('\n') {
            let header_val = if trimmed.contains(' ') {
                format!("Authorization: {}", trimmed)
            } else {
                format!("Authorization: Bearer {}", trimmed)
            };
            cfgs.push(("http.extraHeader", header_val));
        }
    }
    cmd.env("GIT_CONFIG_COUNT", cfgs.len().to_string());
    for (idx, (k, v)) in cfgs.iter().enumerate() {
        cmd.env(format!("GIT_CONFIG_KEY_{}", idx), k);
        cmd.env(format!("GIT_CONFIG_VALUE_{}", idx), v);
    }
}

fn sync_git_source(
    ctx: &ProductionGatewayContext,
    source: &SkillSyncSource,
    allow_loopback: bool,
) -> Result<SkillSyncOutcome, String> {
    if source.url.starts_with('-') {
        return Err("Git URL cannot start with '-'".to_string());
    }
    validate_upstream_url_and_resolve(&source.url, allow_loopback)
        .map_err(|e| format!("Git source URL failed SSRF validation: {}", e))?;

    let safe_id: String = source
        .id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let checkout_dir = PathBuf::from(&ctx.config.data_dir)
        .join("skill-sync")
        .join(safe_id);
    if let Some(parent) = checkout_dir.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating skill-sync directory: {}", e))?;
    }

    let resolved_tok = source.resolved_auth_token();
    if !checkout_dir.join(".git").exists() {
        let mut cmd = Command::new("git");
        apply_git_hardening_env(&mut cmd, resolved_tok.as_deref(), allow_loopback);
        cmd.arg("clone").arg("--depth=1").arg("--single-branch");
        if let Some(ref br) = source.branch {
            cmd.arg("--branch").arg(br);
        }
        cmd.arg("--").arg(&source.url).arg(&checkout_dir);
        let out = cmd
            .output()
            .map_err(|e| format!("Failed to invoke 'git clone': {}", e))?;
        if !out.status.success() {
            return Err(format!(
                "git clone failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    } else {
        let mut set_url = Command::new("git");
        apply_git_hardening_env(&mut set_url, None, allow_loopback);
        let _ = set_url
            .arg("-C")
            .arg(&checkout_dir)
            .arg("remote")
            .arg("set-url")
            .arg("origin")
            .arg("--")
            .arg(&source.url)
            .output();

        let mut fetch = Command::new("git");
        apply_git_hardening_env(&mut fetch, resolved_tok.as_deref(), allow_loopback);
        fetch
            .arg("-C")
            .arg(&checkout_dir)
            .arg("fetch")
            .arg("--depth=1")
            .arg("origin");
        if let Some(ref br) = source.branch {
            fetch.arg(br);
        }
        let out = fetch
            .output()
            .map_err(|e| format!("Failed to invoke 'git fetch': {}", e))?;
        if !out.status.success() {
            return Err(format!(
                "git fetch failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let mut reset_cmd = Command::new("git");
        apply_git_hardening_env(&mut reset_cmd, None, allow_loopback);
        let reset = reset_cmd
            .arg("-C")
            .arg(&checkout_dir)
            .arg("reset")
            .arg("--hard")
            .arg("FETCH_HEAD")
            .output()
            .map_err(|e| format!("Failed to invoke 'git reset': {}", e))?;
        if !reset.status.success() {
            return Err(format!(
                "git reset failed ({}): {}",
                reset.status,
                String::from_utf8_lossy(&reset.stderr).trim()
            ));
        }
    }

    let rev_out = Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .arg("-C")
        .arg(&checkout_dir)
        .arg("rev-parse")
        .arg("HEAD")
        .output()
        .map_err(|e| format!("Failed to invoke 'git rev-parse HEAD': {}", e))?;
    if !rev_out.status.success() {
        return Err("git rev-parse HEAD failed".to_string());
    }
    let head_rev = String::from_utf8_lossy(&rev_out.stdout).trim().to_string();
    if source.last_revision.as_deref() == Some(head_rev.as_str()) {
        return Ok(SkillSyncOutcome {
            source_id: source.id.clone(),
            changed: false,
            revision: Some(head_rev),
            skills_published: Vec::new(),
            skipped_unchanged: true,
        });
    }

    let scan_root = if let Some(ref sd) = source.subdir {
        validate_safe_rel_path(sd)?;
        checkout_dir.join(sd)
    } else {
        checkout_dir.clone()
    };

    let mut skill_dirs = Vec::new();
    find_skill_dirs(&scan_root, &mut skill_dirs);
    let mut published = Vec::new();
    for dir in skill_dirs {
        let slug_ov = if dir == scan_root {
            source.slug_override.as_deref()
        } else {
            None
        };
        let saved = ctx.skills.publish_from_dir(
            &dir,
            slug_ov,
            source.group_slug.clone(),
            source.server_scope.clone(),
        )?;
        published.push(saved.slug.clone());
        ctx.event_bus.publish("skills.saved", saved.to_json());
    }

    Ok(SkillSyncOutcome {
        source_id: source.id.clone(),
        changed: true,
        revision: Some(head_rev),
        skills_published: published,
        skipped_unchanged: false,
    })
}

fn find_skill_dirs(dir: &Path, out: &mut Vec<PathBuf>) {
    if dir.join("SKILL.md").is_file() {
        out.push(dir.to_path_buf());
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = rd.filter_map(Result::ok).map(|e| e.path()).collect();
    children.sort();
    for child in children {
        let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if child.is_dir() {
            find_skill_dirs(&child, out);
        }
    }
}

// ============================================================================
// OCI Distribution v1.1 Skill Sync (Pure Rust over http_blob_exchange)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedOciReference {
    pub scheme: String,
    pub registry: String,
    pub repository: String,
    pub reference: String,
}

/// Parses an OCI artifact reference such as:
/// - `oci://ghcr.io/org/skills:v1`
/// - `https://registry.example.com/org/skills@sha256:...`
/// - `http://127.0.0.1:5000/omni/skills:latest`
pub fn parse_oci_reference(input: &str) -> Result<ParsedOciReference, String> {
    let trimmed = input.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("oci://") {
        ("https".to_string(), r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        ("https".to_string(), r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http".to_string(), r)
    } else {
        return Err(format!(
            "Unsupported OCI reference '{}': expected oci://, https://, or http://",
            input
        ));
    };
    let (registry, repo_and_ref) = rest
        .split_once('/')
        .ok_or_else(|| format!("OCI reference '{}' missing repository path", input))?;
    if registry.is_empty() || repo_and_ref.is_empty() {
        return Err(format!("Invalid OCI reference '{}'", input));
    }
    let (repository, reference) = if let Some((repo, digest)) = repo_and_ref.split_once('@') {
        (repo.to_string(), digest.to_string())
    } else if let Some((repo, tag)) = repo_and_ref.rsplit_once(':') {
        if !tag.contains('/') {
            (repo.to_string(), tag.to_string())
        } else {
            (repo_and_ref.to_string(), "latest".to_string())
        }
    } else {
        (repo_and_ref.to_string(), "latest".to_string())
    };
    if repository.is_empty() || reference.is_empty() {
        return Err(format!(
            "Invalid OCI repository/tag in reference '{}'",
            input
        ));
    }
    Ok(ParsedOciReference {
        scheme,
        registry: registry.to_string(),
        repository,
        reference,
    })
}

/// Parses `WWW-Authenticate: Bearer realm="...",service="...",scope="..."` into key-value pairs.
pub fn parse_www_authenticate_bearer(header_val: &str) -> Option<BTreeMap<String, String>> {
    let trimmed = header_val.trim();
    let rest = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))?;
    let mut params = BTreeMap::new();
    let mut chars = rest.chars().peekable();
    while chars.peek().is_some() {
        while matches!(chars.peek(), Some(' ' | ',' | '\t')) {
            chars.next();
        }
        let mut key = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' || c == ',' {
                break;
            }
            key.push(c);
            chars.next();
        }
        let key = key.trim().to_ascii_lowercase();
        if chars.peek() != Some(&'=') {
            break;
        }
        chars.next(); // consume '='
        let val = if chars.peek() == Some(&'"') {
            chars.next(); // opening quote
            let mut v = String::new();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(esc) = chars.next() {
                        v.push(esc);
                    }
                } else if c == '"' {
                    break;
                } else {
                    v.push(c);
                }
            }
            v
        } else {
            let mut v = String::new();
            while let Some(&c) = chars.peek() {
                if c == ',' {
                    break;
                }
                v.push(c);
                chars.next();
            }
            v.trim().to_string()
        };
        if !key.is_empty() {
            params.insert(key, val);
        }
    }
    if params.contains_key("realm") {
        Some(params)
    } else {
        None
    }
}

fn sync_oci_source(
    ctx: &ProductionGatewayContext,
    source: &SkillSyncSource,
    allow_loopback: bool,
) -> Result<SkillSyncOutcome, String> {
    let parsed = parse_oci_reference(&source.url)?;
    let manifest_url = format!(
        "{}://{}/v2/{}/manifests/{}",
        parsed.scheme, parsed.registry, parsed.repository, parsed.reference
    );
    validate_upstream_url_and_resolve(&manifest_url, allow_loopback)
        .map_err(|e| format!("OCI manifest URL failed SSRF validation: {}", e))?;

    let mut auth_header: Option<String> = source.resolved_auth_token().map(|t| {
        if t.contains(' ') {
            t
        } else {
            format!("Bearer {}", t)
        }
    });

    let accept_header =
        "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/json";
    let build_headers = |auth: &Option<String>, accept: Option<&str>| -> Vec<(String, String)> {
        let mut h = Vec::new();
        if let Some(a) = accept {
            h.push(("Accept".to_string(), a.to_string()));
        }
        if let Some(ref ah) = auth {
            h.push(("Authorization".to_string(), ah.clone()));
        }
        h
    };

    let (mut status, mut resp_headers, mut manifest_bytes) = http_blob_exchange_ssrf_checked(
        &manifest_url,
        "GET",
        &build_headers(&auth_header, Some(accept_header)),
        b"",
        MAX_OCI_REDIRECTS,
        allow_loopback,
    )?;

    // Handle OCI Distribution 401 WWW-Authenticate: Bearer token challenge
    if status == 401 {
        if let Some(www_auth) = resp_headers.get("www-authenticate") {
            if let Some(challenge) = parse_www_authenticate_bearer(www_auth) {
                let realm = challenge
                    .get("realm")
                    .ok_or_else(|| "OCI Bearer challenge missing realm".to_string())?;
                validate_upstream_url_and_resolve(realm, allow_loopback)
                    .map_err(|e| format!("OCI token realm failed SSRF validation: {}", e))?;
                let mut token_url = realm.clone();
                let mut sep = if token_url.contains('?') { '&' } else { '?' };
                if let Some(service) = challenge.get("service") {
                    token_url.push(sep);
                    token_url.push_str("service=");
                    token_url.push_str(&oci_query_encode(service));
                    sep = '&';
                }
                if let Some(scope) = challenge.get("scope") {
                    token_url.push(sep);
                    token_url.push_str("scope=");
                    token_url.push_str(&oci_query_encode(scope));
                }
                let tok_headers = build_headers(&auth_header, Some("application/json"));
                let (tok_status, _tok_hdrs, tok_bytes) = http_blob_exchange_ssrf_checked(
                    &token_url,
                    "GET",
                    &tok_headers,
                    b"",
                    2,
                    allow_loopback,
                )?;
                if !(200..300).contains(&tok_status) {
                    return Err(format!(
                        "OCI Bearer token exchange failed with HTTP {}",
                        tok_status
                    ));
                }
                let tok_json = JsonValue::parse(&String::from_utf8_lossy(&tok_bytes))
                    .map_err(|e| format!("Invalid OCI token JSON: {}", e))?;
                let bearer_tok = tok_json
                    .get("token")
                    .or_else(|| tok_json.get("access_token"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Missing 'token' in OCI auth response".to_string())?;
                auth_header = Some(format!("Bearer {}", bearer_tok));
                let retry = http_blob_exchange_ssrf_checked(
                    &manifest_url,
                    "GET",
                    &build_headers(&auth_header, Some(accept_header)),
                    b"",
                    MAX_OCI_REDIRECTS,
                    allow_loopback,
                )?;
                status = retry.0;
                resp_headers = retry.1;
                manifest_bytes = retry.2;
            }
        }
    }

    if !(200..300).contains(&status) {
        return Err(format!(
            "OCI manifest GET {} failed with HTTP {}",
            manifest_url, status
        ));
    }

    let manifest_digest = resp_headers
        .get("docker-content-digest")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("sha256:{}", sha256_hex(&manifest_bytes)));

    if source.last_revision.as_deref() == Some(manifest_digest.as_str()) {
        return Ok(SkillSyncOutcome {
            source_id: source.id.clone(),
            changed: false,
            revision: Some(manifest_digest),
            skills_published: Vec::new(),
            skipped_unchanged: true,
        });
    }

    let manifest_str = String::from_utf8(manifest_bytes)
        .map_err(|e| format!("OCI manifest is not valid UTF-8: {}", e))?;
    let manifest_json =
        JsonValue::parse(&manifest_str).map_err(|e| format!("Invalid OCI manifest JSON: {}", e))?;
    let layers = manifest_json
        .get("layers")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "OCI manifest missing 'layers' array".to_string())?;

    let default_slug = source.slug_override.clone().unwrap_or_else(|| {
        parsed
            .repository
            .rsplit('/')
            .next()
            .unwrap_or("oci-skill")
            .to_string()
    });

    let mut per_file_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut published_slugs: Vec<String> = Vec::new();

    for layer in layers {
        let digest = layer
            .get("digest")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "OCI layer missing 'digest'".to_string())?;
        let expected_hex = digest
            .strip_prefix("sha256:")
            .ok_or_else(|| format!("Unsupported OCI layer digest algorithm '{}'", digest))?;
        let media_type = layer
            .get("mediaType")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let title_ann = layer
            .get("annotations")
            .and_then(|a| a.get("org.opencontainers.image.title"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let blob_url = format!(
            "{}://{}/v2/{}/blobs/{}",
            parsed.scheme, parsed.registry, parsed.repository, digest
        );
        let (blob_status, _blob_hdrs, blob_bytes) = http_blob_exchange_ssrf_checked(
            &blob_url,
            "GET",
            &build_headers(&auth_header, None),
            b"",
            MAX_OCI_REDIRECTS,
            allow_loopback,
        )?;
        if !(200..300).contains(&blob_status) {
            return Err(format!(
                "OCI blob GET {} failed with HTTP {}",
                digest, blob_status
            ));
        }

        let actual_hex = sha256_hex(&blob_bytes);
        if !actual_hex.eq_ignore_ascii_case(expected_hex) {
            return Err(format!(
                "OCI layer digest verification failed for {}: expected sha256:{}, got sha256:{}",
                digest, expected_hex, actual_hex
            ));
        }

        let is_gzip = blob_bytes.len() >= 2 && blob_bytes[0] == 0x1f && blob_bytes[1] == 0x8b;
        if is_gzip || media_type.contains("+gzip") || media_type.contains("tar.gz") {
            let tar_bytes = gunzip_bytes(&blob_bytes)?;
            let entries = extract_tar_entries(&tar_bytes)?;
            let slugs = ingest_skill_entries(ctx, source, &default_slug, entries)?;
            published_slugs.extend(slugs);
        } else if media_type.contains("tar") || looks_like_ustar(&blob_bytes) {
            let entries = extract_tar_entries(&blob_bytes)?;
            let slugs = ingest_skill_entries(ctx, source, &default_slug, entries)?;
            published_slugs.extend(slugs);
        } else if let Some(title) = title_ann {
            validate_safe_rel_path(title)?;
            per_file_entries.push((title.to_string(), blob_bytes));
        } else if media_type.contains("json")
            || blob_bytes
                .iter()
                .find(|b| !b.is_ascii_whitespace())
                .copied()
                == Some(b'{')
            || blob_bytes
                .iter()
                .find(|b| !b.is_ascii_whitespace())
                .copied()
                == Some(b'[')
        {
            let json_str = String::from_utf8(blob_bytes)
                .map_err(|e| format!("OCI JSON skill layer invalid UTF-8: {}", e))?;
            let parsed_layer = JsonValue::parse(&json_str)
                .map_err(|e| format!("Invalid OCI JSON skill layer: {}", e))?;
            let items: Vec<JsonValue> = match parsed_layer {
                JsonValue::Array(arr) => arr,
                obj @ JsonValue::Object(_) => vec![obj],
                _ => {
                    return Err("OCI JSON skill layer must be an object or array".to_string());
                }
            };
            for item in items {
                let mut rec = SkillRecord::from_json(&item).ok_or_else(|| {
                    "Invalid OCI JSON skill record: 'slug' and 'files' (including SKILL.md) are required"
                        .to_string()
                })?;
                if rec.group_slug.is_none() {
                    rec.group_slug = source.group_slug.clone();
                }
                if rec.server_scope.is_none() {
                    rec.server_scope = source.server_scope.clone();
                }
                rec.auto_generated = false;
                rec.validate()?;
                let saved = ctx.registry.save_skill(rec)?;
                published_slugs.push(saved.slug.clone());
                ctx.event_bus.publish("skills.saved", saved.to_json());
            }
        } else {
            return Err(format!(
                "Unsupported OCI skill layer mediaType '{}' without org.opencontainers.image.title",
                media_type
            ));
        }
    }

    if !per_file_entries.is_empty() {
        let slugs = ingest_skill_entries(ctx, source, &default_slug, per_file_entries)?;
        published_slugs.extend(slugs);
    }

    Ok(SkillSyncOutcome {
        source_id: source.id.clone(),
        changed: true,
        revision: Some(manifest_digest),
        skills_published: published_slugs,
        skipped_unchanged: false,
    })
}

fn ingest_skill_entries(
    ctx: &ProductionGatewayContext,
    source: &SkillSyncSource,
    default_slug: &str,
    entries: Vec<(String, Vec<u8>)>,
) -> Result<Vec<String>, String> {
    // Discover every skill root directory containing a `SKILL.md` (depth 0, depth 1, or nested e.g. `skills/<slug>/SKILL.md`)
    let mut skill_roots: Vec<String> = entries
        .iter()
        .filter_map(|(p, _)| {
            if p == "SKILL.md" {
                Some(String::new())
            } else {
                p.strip_suffix("/SKILL.md").map(String::from)
            }
        })
        .collect();
    skill_roots.sort();
    skill_roots.dedup();

    let single_root = skill_roots.len() == 1;
    let mut grouped: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();
    for root in &skill_roots {
        let slug = if root.is_empty() {
            default_slug.to_string()
        } else if single_root && source.slug_override.is_some() {
            source.slug_override.clone().unwrap()
        } else {
            root.rsplit('/').next().unwrap_or(default_slug).to_string()
        };
        let prefix = if root.is_empty() {
            String::new()
        } else {
            format!("{}/", root)
        };
        for (path, bytes) in &entries {
            let rel_opt = if prefix.is_empty() {
                Some(path.as_str())
            } else {
                path.strip_prefix(&prefix)
            };
            if let Some(rel) = rel_opt {
                if !rel.is_empty() {
                    grouped
                        .entry(slug.clone())
                        .or_default()
                        .push((rel.to_string(), bytes.clone()));
                }
            }
        }
    }

    let mut published = Vec::new();
    for (slug, files_raw) in grouped {
        if !files_raw.iter().any(|(p, _)| p == "SKILL.md") {
            continue;
        }
        if files_raw.len() > SKILL_MAX_FILES {
            return Err(format!(
                "OCI skill '{}' exceeds maximum of {} files",
                slug, SKILL_MAX_FILES
            ));
        }
        let mut total = 0usize;
        let mut files = Vec::with_capacity(files_raw.len());
        for (rel, bytes) in files_raw {
            total = total.saturating_add(bytes.len());
            if total > SKILL_MAX_TOTAL_BYTES {
                return Err(format!(
                    "OCI skill '{}' exceeds {} byte total size limit",
                    slug, SKILL_MAX_TOTAL_BYTES
                ));
            }
            let is_bin = is_binary_ext(&rel) || std::str::from_utf8(&bytes).is_err();
            let mime = guess_mime(&rel, is_bin);
            if is_bin {
                files.push(SkillFileEntry::new_binary(rel, mime, &bytes));
            } else {
                let text = String::from_utf8(bytes)
                    .map_err(|e| format!("Invalid UTF-8 in '{}': {}", rel, e))?;
                files.push(SkillFileEntry::new(rel, mime, text));
            }
        }
        let mut rec = SkillRecord {
            slug,
            name: String::new(),
            description: String::new(),
            version: String::new(),
            group_slug: source.group_slug.clone(),
            server_scope: source.server_scope.clone(),
            auto_generated: false,
            files,
            manifest_sha256: String::new(),
            updated_at: crate::logging::now_epoch_secs(),
        };
        rec.validate()?;
        let saved = ctx.registry.save_skill(rec)?;
        published.push(saved.slug.clone());
        ctx.event_bus.publish("skills.saved", saved.to_json());
    }
    Ok(published)
}

fn oci_query_encode(input: &str) -> String {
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

/// Validates that an archive or relative path contains zero path-traversal components (`..`),
/// zero leading slashes, zero backslashes, and zero NUL/control bytes.
pub fn validate_safe_rel_path(raw: &str) -> Result<String, String> {
    let stripped = raw.strip_prefix("./").unwrap_or(raw);
    if stripped.is_empty()
        || stripped.starts_with('/')
        || stripped.contains('\\')
        || stripped.contains('\0')
        || stripped.bytes().any(|b| b < 0x20)
    {
        return Err(format!("Unsafe path rejected (traversal guard): '{}'", raw));
    }
    let mut parts = Vec::new();
    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains(':') {
            return Err(format!("Path traversal rejected: '{}'", raw));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(format!("Empty normalized path: '{}'", raw));
    }
    Ok(parts.join("/"))
}

// ============================================================================
// Safe Pure-Rust USTAR Tar Extractor (with strict path-traversal & link guard)
// ============================================================================

fn looks_like_ustar(data: &[u8]) -> bool {
    data.len() >= 512 && (&data[257..262] == b"ustar")
}

/// Parses a PAX extended header (`len key=value\n`) and extracts `path` if present.
fn parse_pax_path(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    for line in text.lines() {
        if let Some((_, kv)) = line.split_once(' ') {
            if let Some(val) = kv.strip_prefix("path=") {
                if !val.is_empty() && val.len() <= 4096 {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

/// Extracts regular files from a POSIX USTAR/PAX/GNU tar archive, strictly rejecting path traversal,
/// symlinks, hardlinks, device nodes, and oversized archives.
pub fn extract_tar_entries(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut total_bytes = 0usize;
    let mut next_long_name: Option<String> = None;

    while offset + 512 <= data.len() {
        let header = &data[offset..offset + 512];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        offset += 512;

        let raw_name = cstr_field(&header[0..100]);
        let raw_prefix = if &header[257..262] == b"ustar" {
            cstr_field(&header[345..500])
        } else {
            ""
        };
        let default_name = if raw_prefix.is_empty() {
            raw_name.to_string()
        } else {
            format!("{}/{}", raw_prefix.trim_end_matches('/'), raw_name)
        };

        let size_str = cstr_field(&header[124..136]).trim();
        let size = if size_str.is_empty() {
            0usize
        } else {
            usize::from_str_radix(size_str, 8).map_err(|_| {
                format!(
                    "Invalid tar octal size '{}' for '{}'",
                    size_str, default_name
                )
            })?
        };
        let typeflag = header[156];
        let padded = size
            .checked_add(511)
            .map(|n| n & !511)
            .ok_or_else(|| format!("Tar entry size overflow for '{}'", default_name))?;
        if offset.checked_add(padded).map_or(true, |e| e > data.len()) {
            return Err(format!("Truncated tar entry '{}'", default_name));
        }
        let payload = &data[offset..offset + size];
        offset += padded;

        match typeflag {
            b'L' => {
                // GNU longname extension for the immediately following entry
                if size > 4096 {
                    return Err("Tar GNU longname exceeds 4096 bytes".to_string());
                }
                let long_str = cstr_field(payload).to_string();
                if !long_str.is_empty() {
                    next_long_name = Some(long_str);
                }
            }
            b'x' => {
                // PAX per-file extended header: capture path=... override if present
                if let Some(pax_path) = parse_pax_path(payload) {
                    next_long_name = Some(pax_path);
                }
            }
            b'g' => {
                // PAX global extended header — skip safely
            }
            b'5' => {
                let full_name = next_long_name.take().unwrap_or(default_name);
                // Directory entry: validate path safety if non-root, ignore content
                if !full_name.trim_matches('/').is_empty() && full_name != "." && full_name != "./"
                {
                    let _ = validate_safe_rel_path(full_name.trim_end_matches('/'))?;
                }
            }
            b'0' | 0 => {
                let full_name = next_long_name.take().unwrap_or(default_name);
                let clean = validate_safe_rel_path(&full_name)?;
                if out.len() >= SKILL_MAX_FILES {
                    return Err(format!(
                        "Tar archive exceeds maximum of {} files",
                        SKILL_MAX_FILES
                    ));
                }
                total_bytes = total_bytes.saturating_add(size);
                if total_bytes > SKILL_MAX_TOTAL_BYTES {
                    return Err(format!(
                        "Tar archive exceeds {} byte total size limit",
                        SKILL_MAX_TOTAL_BYTES
                    ));
                }
                out.push((clean, payload.to_vec()));
            }
            b'1' | b'2' => {
                let full_name = next_long_name.take().unwrap_or(default_name);
                return Err(format!(
                    "Tar archive symlink/hardlink rejected for security: '{}'",
                    full_name
                ));
            }
            other => {
                let full_name = next_long_name.take().unwrap_or(default_name);
                return Err(format!(
                    "Unsupported tar entry typeflag {} for '{}'",
                    other, full_name
                ));
            }
        }
    }
    Ok(out)
}

fn cstr_field(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

// ============================================================================
// Pure-Rust RFC 1952 (GZIP) + RFC 1951 (DEFLATE) Decompressor (0 External Crates)
// ============================================================================

/// Decompresses a GZIP (RFC 1952) byte stream in pure Rust with a 32 MiB bomb cap
/// and CRC-32 / ISIZE trailer verification.
pub fn gunzip_bytes(input: &[u8]) -> Result<Vec<u8>, String> {
    if input.len() < 18 || input[0] != 0x1f || input[1] != 0x8b || input[2] != 8 {
        return Err("Invalid GZIP header".to_string());
    }
    let flg = input[3];
    let mut pos = 10usize;
    if flg & 0x04 != 0 {
        if pos + 2 > input.len() {
            return Err("Truncated GZIP FEXTRA".to_string());
        }
        let xlen = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    if flg & 0x08 != 0 {
        while pos < input.len() && input[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flg & 0x10 != 0 {
        while pos < input.len() && input[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flg & 0x02 != 0 {
        pos = pos.saturating_add(2);
    }
    if pos.saturating_add(8) > input.len() {
        return Err("Truncated GZIP stream".to_string());
    }

    let deflate_slice = &input[pos..input.len() - 8];
    let out = inflate_deflate(deflate_slice, MAX_GUNZIP_BYTES)?;

    let trailer = &input[input.len() - 8..];
    let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let expected_isize = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    let actual_crc = crc32_ieee(&out);
    if actual_crc != expected_crc {
        return Err(format!(
            "GZIP CRC-32 mismatch: expected {:08x}, got {:08x}",
            expected_crc, actual_crc
        ));
    }
    if (out.len() as u32) != expected_isize {
        return Err(format!(
            "GZIP ISIZE mismatch: expected {}, got {}",
            expected_isize,
            out.len() as u32
        ));
    }
    Ok(out)
}

/// Computes IEEE 802.3 CRC-32 (used for RFC 1952 GZIP verification).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn fill(&mut self, needed: u32) -> Result<(), String> {
        while self.bit_cnt < needed {
            if self.byte_pos >= self.data.len() {
                return Err("Unexpected EOF in DEFLATE stream".to_string());
            }
            self.bit_buf |= (self.data[self.byte_pos] as u64) << self.bit_cnt;
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u32) -> Result<u32, String> {
        if n == 0 {
            return Ok(0);
        }
        self.fill(n)?;
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop = self.bit_cnt % 8;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
    }

    fn read_u16_aligned(&mut self) -> Result<u16, String> {
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn read_exact_aligned(&mut self, len: usize, out: &mut Vec<u8>) -> Result<(), String> {
        let mut remaining = len;
        while remaining > 0 && self.bit_cnt >= 8 {
            out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
            remaining -= 1;
        }
        if self.byte_pos + remaining > self.data.len() {
            return Err("Unexpected EOF in stored DEFLATE block".to_string());
        }
        out.extend_from_slice(&self.data[self.byte_pos..self.byte_pos + remaining]);
        self.byte_pos += remaining;
        Ok(())
    }
}

struct HuffmanTree {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len as usize >= counts.len() {
                return Err("Invalid Huffman code length".to_string());
            }
            if len > 0 {
                counts[len as usize] += 1;
            }
        }
        // Validate Kraft's inequality so oversubscribed code tables cannot cause underflow/panic
        let mut left: i32 = 1;
        for &cnt in &counts[1..16] {
            left = (left << 1) - (cnt as i32);
            if left < 0 {
                return Err("Oversubscribed Huffman code lengths in DEFLATE stream".to_string());
            }
        }
        let mut offsets = [0u16; 16];
        let mut sum = 0u16;
        for bits in 1..16 {
            offsets[bits] = sum;
            sum = sum.saturating_add(counts[bits]);
        }
        let mut symbols = vec![0u16; sum as usize];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[len as usize] as usize;
                symbols[idx] = sym as u16;
                offsets[len as usize] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, String> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= reader.read_bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                let sym_idx = usize::try_from(index + (code - first))
                    .map_err(|_| "Invalid Huffman code index in DEFLATE stream".to_string())?;
                return self
                    .symbols
                    .get(sym_idx)
                    .copied()
                    .ok_or_else(|| "Invalid Huffman symbol lookup in DEFLATE stream".to_string());
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("Invalid Huffman code in DEFLATE stream".to_string())
    }
}

fn inflate_deflate(input: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    let mut reader = BitReader::new(input);
    let mut out = Vec::new();

    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_byte();
                let len = reader.read_u16_aligned()?;
                let nlen = reader.read_u16_aligned()?;
                if len != !nlen {
                    return Err("Corrupt stored DEFLATE block length".to_string());
                }
                if out.len().saturating_add(len as usize) > max_out {
                    return Err("Decompressed payload exceeds safety limit".to_string());
                }
                reader.read_exact_aligned(len as usize, &mut out)?;
            }
            1 | 2 => {
                let (litlen_tree, dist_tree) = if btype == 1 {
                    let mut ll = [0u8; 288];
                    ll[..144].fill(8);
                    ll[144..256].fill(9);
                    ll[256..280].fill(7);
                    ll[280..288].fill(8);
                    let dl = [5u8; 32];
                    (
                        HuffmanTree::from_lengths(&ll)?,
                        HuffmanTree::from_lengths(&dl)?,
                    )
                } else {
                    let hlit = reader.read_bits(5)? as usize + 257;
                    let hdist = reader.read_bits(5)? as usize + 1;
                    let hclen = reader.read_bits(4)? as usize + 4;
                    let mut cl_lens = [0u8; 19];
                    for i in 0..hclen {
                        cl_lens[CL_ORDER[i]] = reader.read_bits(3)? as u8;
                    }
                    let cl_tree = HuffmanTree::from_lengths(&cl_lens)?;
                    let total_codes = hlit + hdist;
                    let mut lens = Vec::with_capacity(total_codes);
                    while lens.len() < total_codes {
                        let sym = cl_tree.decode(&mut reader)?;
                        match sym {
                            0..=15 => lens.push(sym as u8),
                            16 => {
                                let prev = *lens
                                    .last()
                                    .ok_or_else(|| "DEFLATE repeat without previous".to_string())?;
                                let rep = reader.read_bits(2)? as usize + 3;
                                for _ in 0..rep {
                                    lens.push(prev);
                                }
                            }
                            17 => {
                                let rep = reader.read_bits(3)? as usize + 3;
                                lens.resize(lens.len() + rep, 0);
                            }
                            18 => {
                                let rep = reader.read_bits(7)? as usize + 11;
                                lens.resize(lens.len() + rep, 0);
                            }
                            _ => return Err("Invalid DEFLATE code-length symbol".to_string()),
                        }
                    }
                    if lens.len() != total_codes {
                        return Err("DEFLATE code lengths overflow".to_string());
                    }
                    (
                        HuffmanTree::from_lengths(&lens[..hlit])?,
                        HuffmanTree::from_lengths(&lens[hlit..])?,
                    )
                };

                loop {
                    let sym = litlen_tree.decode(&mut reader)?;
                    if sym < 256 {
                        if out.len() >= max_out {
                            return Err("Decompressed payload exceeds safety limit".to_string());
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let li = (sym - 257) as usize;
                        if li >= LEN_BASE.len() {
                            return Err("Invalid DEFLATE length code".to_string());
                        }
                        let length =
                            LEN_BASE[li] as usize + reader.read_bits(LEN_EXTRA[li])? as usize;
                        let di = dist_tree.decode(&mut reader)? as usize;
                        if di >= DIST_BASE.len() {
                            return Err("Invalid DEFLATE distance code".to_string());
                        }
                        let dist =
                            DIST_BASE[di] as usize + reader.read_bits(DIST_EXTRA[di])? as usize;
                        if dist == 0 || dist > out.len() {
                            return Err("Invalid DEFLATE back-reference distance".to_string());
                        }
                        if out.len().saturating_add(length) > max_out {
                            return Err("Decompressed payload exceeds safety limit".to_string());
                        }
                        for _ in 0..length {
                            let b = out[out.len() - dist];
                            out.push(b);
                        }
                    }
                }
            }
            _ => return Err("Invalid DEFLATE block type 3".to_string()),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(out)
}

fn is_binary_ext(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".png", ".jpg", ".jpeg", ".webp", ".gif", ".pdf", ".wasm", ".ico", ".woff2", ".zip", ".bin",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn guess_mime(path: &str, is_binary: bool) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".md") {
        "text/markdown"
    } else if lower.ends_with(".ts") || lower.ends_with(".d.ts") {
        "application/typescript"
    } else if lower.ends_with(".js") {
        "application/javascript"
    } else if lower.ends_with(".json") {
        "application/json"
    } else if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        "application/yaml"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".wasm") {
        "application/wasm"
    } else if is_binary {
        "application/octet-stream"
    } else {
        "text/plain"
    }
}
