//! Universal Multi-Cloud File Blob Storage Engine (`io.modelcontextprotocol/files`, SEP-2356, v6.8.0).
//!
//! Pure `#![forbid(unsafe_code)]` Rust with zero vendor SDK crates, supporting:
//! - `local` (default): Local disk, Docker volume, NFS, or Kubernetes `ReadWriteMany` PVC
//! - `postgres`: Chunked `BYTEA` in `omni_file_blob_chunks` (works over Postgres/SQLite/WAL)
//! - `s3`: AWS SigV4 (AWS S3, Cloudflare R2, MinIO, DigitalOcean Spaces, Backblaze B2, Ceph RGW, OCI)
//! - `gcs`: Google Cloud Storage native REST API (Bearer OAuth2 / Service Account token)
//! - `azure`: Microsoft Azure Blob Storage REST API (SharedKey HMAC-SHA256 / SAS / Bearer)
//! - `http`: Generic HTTP / WebDAV `PUT`/`GET`/`Range`/`DELETE` blob proxy.

use crate::config::OmniConfig;
use crate::control_plane::MCPRegistry;
use crate::logging::now_epoch_secs;
use crate::models::{constant_time_eq, continuation_key, generate_ulid, FileBlobRecord};
use crate::storage::audit_log::{hmac_sha256, sha256_hex};
use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const BLOB_CHUNK_BYTES: usize = 256 * 1024;
/// Default pre-expiry credential refresh skew (5 minutes).
pub const CREDENTIAL_REFRESH_SKEW_SECS: u64 = 300;

/// Thread-safe short-lived credential cache with configurable pre-expiry refresh skew.
#[derive(Debug)]
pub struct CachedCredential<T> {
    inner: Mutex<Option<(T, u64)>>,
    skew_secs: u64,
}

impl<T> Default for CachedCredential<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> CachedCredential<T> {
    pub fn new() -> Self {
        Self::with_skew(CREDENTIAL_REFRESH_SKEW_SECS)
    }

    pub fn with_skew(skew_secs: u64) -> Self {
        Self {
            inner: Mutex::new(None),
            skew_secs,
        }
    }

    pub fn invalidate(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = None;
        }
    }
}

impl<T: Clone> CachedCredential<T> {
    /// Returns the cached credential if `now_secs + skew_secs < expires_at`, otherwise invokes
    /// `refresh` to obtain a fresh `(credential, expires_at_epoch_secs)` pair and caches it.
    pub fn get_or_refresh<F>(&self, now_secs: u64, refresh: F) -> Result<T, String>
    where
        F: FnOnce() -> Result<(T, u64), String>,
    {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "Credential cache lock poisoned".to_string())?;
        if let Some((ref value, expires_at)) = *guard {
            if now_secs.saturating_add(self.skew_secs) < expires_at {
                return Ok(value.clone());
            }
        }
        let (fresh, expires_at) = refresh()?;
        *guard = Some((fresh.clone(), expires_at));
        Ok(fresh)
    }

    pub fn get_or_refresh_now<F>(&self, refresh: F) -> Result<T, String>
    where
        F: FnOnce(u64) -> Result<(T, u64), String>,
    {
        let now = current_epoch_secs();
        self.get_or_refresh(now, || refresh(now))
    }
}

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Parses an ISO-8601 / RFC 3339 UTC or offset timestamp into Unix epoch seconds.
/// Supports `YYYY-MM-DDTHH:MM:SSZ`, fractional seconds (`.123456Z`), and `±HH:MM` offsets.
pub fn parse_iso8601_epoch(input: &str) -> Option<u64> {
    let s = input.trim();
    if s.len() < 20 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let min: u32 = s[14..16].parse().ok()?;
    let sec: u32 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        rest = &after_dot[digits..];
    }

    let tz_offset_secs: i64 = if rest.eq_ignore_ascii_case("Z") {
        0
    } else if rest.len() >= 5 && matches!(rest.as_bytes()[0], b'+' | b'-') {
        let sign: i64 = if rest.as_bytes()[0] == b'+' { 1 } else { -1 };
        let tz = &rest[1..];
        let (tz_h, tz_m) = if let Some((h, m)) = tz.split_once(':') {
            (h.parse::<i64>().ok()?, m.parse::<i64>().ok()?)
        } else if tz.len() == 4 {
            (tz[0..2].parse::<i64>().ok()?, tz[2..4].parse::<i64>().ok()?)
        } else {
            return None;
        };
        if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
            return None;
        }
        sign * (tz_h * 3600 + tz_m * 60)
    } else {
        return None;
    };

    // Howard Hinnant days_from_civil algorithm
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_adj = if month > 2 {
        (month - 3) as i64
    } else {
        (month + 9) as i64
    };
    let doy = (153 * m_adj + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days
        .checked_mul(86_400)?
        .checked_add((hour as i64) * 3600 + (min as i64) * 60 + (sec as i64))?
        .checked_sub(tz_offset_secs)?;
    if secs < 0 {
        None
    } else {
        Some(secs as u64)
    }
}

/// Zero-dependency XML element extractor for AWS STS responses (e.g. `<AccessKeyId>...</AccessKeyId>`).
pub fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open_prefix = format!("<{}", tag);
    let close_tag = format!("</{}>", tag);
    let mut search_from = 0usize;
    while let Some(rel_start) = xml[search_from..].find(&open_prefix) {
        let start = search_from + rel_start;
        let after_name = start + open_prefix.len();
        let next_byte = xml.as_bytes().get(after_name).copied();
        if !matches!(next_byte, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n')) {
            search_from = after_name;
            continue;
        }
        let open_end = xml[after_name..].find('>')? + after_name;
        if xml.as_bytes().get(open_end.saturating_sub(1)) == Some(&b'/') {
            return Some(String::new());
        }
        let content_start = open_end + 1;
        let close_pos = xml[content_start..].find(&close_tag)? + content_start;
        let raw = xml[content_start..close_pos].trim();
        return Some(
            raw.replace("&amp;", "&")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&apos;", "'"),
        );
    }
    None
}

fn url_form_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

/// Universal cloud-agnostic blob storage backend trait.
pub trait FileBlobBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn put_bytes(&self, storage_key: &str, data: &[u8], content_type: &str) -> Result<(), String>;
    fn get_bytes(&self, storage_key: &str) -> Result<Vec<u8>, String>;
    fn get_range(&self, storage_key: &str, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let all = self.get_bytes(storage_key)?;
        let start = (offset as usize).min(all.len());
        let end = start.saturating_add(len).min(all.len());
        Ok(all[start..end].to_vec())
    }
    fn delete(&self, storage_key: &str) -> Result<(), String>;
}

// ============================================================================
// 1. Local / Shared POSIX Backend
// ============================================================================

pub struct LocalFileBlobBackend {
    base_dir: PathBuf,
}

impl LocalFileBlobBackend {
    pub fn new(base_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&base_dir);
        Self { base_dir }
    }

    fn resolve_path(&self, storage_key: &str) -> Result<PathBuf, String> {
        if storage_key.is_empty()
            || storage_key.contains("..")
            || storage_key.contains('/')
            || storage_key.contains('\\')
        {
            return Err(format!("Invalid local blob storage key '{}'", storage_key));
        }
        Ok(self.base_dir.join(storage_key))
    }
}

impl FileBlobBackend for LocalFileBlobBackend {
    fn backend_name(&self) -> &'static str {
        "local"
    }

    fn put_bytes(&self, storage_key: &str, data: &[u8], _content_type: &str) -> Result<(), String> {
        let _ = fs::create_dir_all(&self.base_dir);
        let path = self.resolve_path(storage_key)?;
        let tmp = path.with_extension("tmp");
        let mut f = File::create(&tmp).map_err(|e| format!("Failed to create blob file: {}", e))?;
        f.write_all(data)
            .map_err(|e| format!("Failed to write blob file: {}", e))?;
        f.flush()
            .map_err(|e| format!("Failed to flush blob file: {}", e))?;
        drop(f);
        fs::rename(&tmp, &path).map_err(|e| format!("Failed to commit blob file: {}", e))?;
        Ok(())
    }

    fn get_bytes(&self, storage_key: &str) -> Result<Vec<u8>, String> {
        let path = self.resolve_path(storage_key)?;
        fs::read(&path).map_err(|e| format!("Failed to read blob '{}': {}", storage_key, e))
    }

    fn get_range(&self, storage_key: &str, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let path = self.resolve_path(storage_key)?;
        let mut f = File::open(&path)
            .map_err(|e| format!("Failed to open blob '{}': {}", storage_key, e))?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| format!("Failed to seek blob '{}': {}", storage_key, e))?;
        let mut buf = vec![0u8; len];
        let mut read_total = 0usize;
        while read_total < len {
            let n = f
                .read(&mut buf[read_total..])
                .map_err(|e| format!("Failed to read blob range: {}", e))?;
            if n == 0 {
                break;
            }
            read_total += n;
        }
        buf.truncate(read_total);
        Ok(buf)
    }

    fn delete(&self, storage_key: &str) -> Result<(), String> {
        let path = self.resolve_path(storage_key)?;
        if path.exists() {
            fs::remove_file(&path).map_err(|e| format!("Failed to delete blob: {}", e))?;
        }
        Ok(())
    }
}

// ============================================================================
// 2. PostgreSQL / SQLite / WAL Chunked BYTEA Backend
// ============================================================================

pub struct PostgresFileBlobBackend {
    registry: MCPRegistry,
}

impl PostgresFileBlobBackend {
    pub fn new(registry: MCPRegistry) -> Self {
        Self { registry }
    }
}

impl FileBlobBackend for PostgresFileBlobBackend {
    fn backend_name(&self) -> &'static str {
        "postgres"
    }

    fn put_bytes(&self, storage_key: &str, data: &[u8], _content_type: &str) -> Result<(), String> {
        let backend = self.registry.backend().ok_or_else(|| {
            "No durable RegistryStorageBackend attached for postgres file storage".to_string()
        })?;
        backend.delete_file_blob_chunks(storage_key);
        if data.is_empty() {
            backend.save_file_blob_chunk(storage_key, 0, &[])?;
            return Ok(());
        }
        for (idx, chunk) in data.chunks(BLOB_CHUNK_BYTES).enumerate() {
            backend.save_file_blob_chunk(storage_key, idx as u32, chunk)?;
        }
        Ok(())
    }

    fn get_bytes(&self, storage_key: &str) -> Result<Vec<u8>, String> {
        let backend = self
            .registry
            .backend()
            .ok_or_else(|| "No durable RegistryStorageBackend attached".to_string())?;
        let chunks = backend.load_file_blob_chunks(storage_key)?;
        let total: usize = chunks.iter().map(|c| c.len()).sum();
        let mut out = Vec::with_capacity(total);
        for c in chunks {
            out.extend_from_slice(&c);
        }
        Ok(out)
    }

    fn delete(&self, storage_key: &str) -> Result<(), String> {
        if let Some(backend) = self.registry.backend() {
            backend.delete_file_blob_chunks(storage_key);
        }
        Ok(())
    }
}

// ============================================================================
// 3. AWS S3 / S3-Compatible (SigV4) Backend
// ============================================================================

#[derive(Clone, Debug)]
pub struct S3BlobConfig {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub path_style: bool,
}

impl S3BlobConfig {
    pub fn from_env() -> Self {
        let region = env::var("OMNI_S3_REGION")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env::var("AWS_REGION").ok().filter(|s| !s.trim().is_empty()))
            .or_else(|| {
                env::var("AWS_DEFAULT_REGION")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_else(|| "us-east-1".to_string());
        let bucket = env::var("OMNI_S3_BUCKET").unwrap_or_else(|_| "omni-mcp-blobs".to_string());
        let endpoint = env::var("OMNI_S3_ENDPOINT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("https://s3.{}.amazonaws.com", region));
        let path_style = env::var("OMNI_S3_PATH_STYLE")
            .map(|v| matches!(v.trim().to_lowercase().as_str(), "true" | "1" | "yes"))
            .unwrap_or(true);
        let access_key_id = env::var("OMNI_S3_ACCESS_KEY_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                env::var("AWS_ACCESS_KEY_ID")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_default();
        let secret_access_key = env::var("OMNI_S3_SECRET_ACCESS_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                env::var("AWS_SECRET_ACCESS_KEY")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_default();
        Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            bucket,
            region,
            access_key_id,
            secret_access_key,
            path_style,
        }
    }
}

/// Resolved AWS credentials (static or short-lived EKS Pod Identity / IRSA STS session).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AwsCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

#[derive(Clone, Debug, Default)]
struct AwsWorkloadIdentityConfig {
    static_session_token: Option<String>,
    eks_credentials_uri: Option<String>,
    eks_auth_token_file: Option<String>,
    irsa_web_identity_token_file: Option<String>,
    irsa_role_arn: Option<String>,
    irsa_role_session_name: String,
    sts_endpoint: Option<String>,
}

impl AwsWorkloadIdentityConfig {
    fn from_env() -> Self {
        let non_empty = |k: &str| {
            env::var(k)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        Self {
            static_session_token: non_empty("OMNI_S3_SESSION_TOKEN")
                .or_else(|| non_empty("AWS_SESSION_TOKEN")),
            eks_credentials_uri: non_empty("AWS_CONTAINER_CREDENTIALS_FULL_URI"),
            eks_auth_token_file: non_empty("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"),
            irsa_web_identity_token_file: non_empty("AWS_WEB_IDENTITY_TOKEN_FILE"),
            irsa_role_arn: non_empty("AWS_ROLE_ARN"),
            irsa_role_session_name: non_empty("AWS_ROLE_SESSION_NAME")
                .unwrap_or_else(|| "omni-mcp-gateway".to_string()),
            sts_endpoint: non_empty("OMNI_AWS_STS_ENDPOINT")
                .or_else(|| non_empty("AWS_ENDPOINT_URL_STS")),
        }
    }
}

pub struct S3FileBlobBackend {
    pub cfg: S3BlobConfig,
    wi: AwsWorkloadIdentityConfig,
    cred_cache: CachedCredential<AwsCredentials>,
}

impl S3FileBlobBackend {
    pub fn new(cfg: S3BlobConfig) -> Self {
        Self {
            cfg,
            wi: AwsWorkloadIdentityConfig {
                irsa_role_session_name: "omni-mcp-gateway".to_string(),
                ..AwsWorkloadIdentityConfig::default()
            },
            cred_cache: CachedCredential::new(),
        }
    }

    /// Creates an S3 backend from environment variables, automatically wiring static keys,
    /// AWS EKS Pod Identity (`AWS_CONTAINER_CREDENTIALS_FULL_URI`), or IRSA
    /// (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN`).
    pub fn from_env() -> Self {
        Self {
            cfg: S3BlobConfig::from_env(),
            wi: AwsWorkloadIdentityConfig::from_env(),
            cred_cache: CachedCredential::new(),
        }
    }

    pub fn with_session_token(mut self, token: impl Into<String>) -> Self {
        let t = token.into();
        self.wi.static_session_token = if t.trim().is_empty() { None } else { Some(t) };
        self
    }

    pub fn with_eks_pod_identity(
        mut self,
        credentials_uri: impl Into<String>,
        auth_token_file: Option<String>,
    ) -> Self {
        self.wi.eks_credentials_uri = Some(credentials_uri.into());
        self.wi.eks_auth_token_file = auth_token_file;
        self
    }

    pub fn with_irsa(
        mut self,
        web_identity_token_file: impl Into<String>,
        role_arn: impl Into<String>,
        sts_endpoint: Option<String>,
    ) -> Self {
        self.wi.irsa_web_identity_token_file = Some(web_identity_token_file.into());
        self.wi.irsa_role_arn = Some(role_arn.into());
        self.wi.sts_endpoint = sts_endpoint;
        self
    }

    /// Resolves AWS credentials following the keyless chain:
    /// 1. Static `access_key_id` + `secret_access_key` (+ optional session token)
    /// 2. EKS Pod Identity (`AWS_CONTAINER_CREDENTIALS_FULL_URI` + re-read auth token file)
    /// 3. IRSA (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN` -> STS `AssumeRoleWithWebIdentity`)
    pub fn resolve_credentials(&self) -> Result<AwsCredentials, String> {
        if !self.cfg.access_key_id.is_empty() && !self.cfg.secret_access_key.is_empty() {
            return Ok(AwsCredentials {
                access_key_id: self.cfg.access_key_id.clone(),
                secret_access_key: self.cfg.secret_access_key.clone(),
                session_token: self.wi.static_session_token.clone(),
            });
        }
        if let Some(ref uri) = self.wi.eks_credentials_uri {
            let uri_clone = uri.clone();
            let auth_file = self.wi.eks_auth_token_file.clone();
            return self.cred_cache.get_or_refresh_now(|now| {
                fetch_aws_eks_pod_identity(&uri_clone, auth_file.as_deref(), now)
            });
        }
        if let (Some(ref token_file), Some(ref role_arn)) = (
            &self.wi.irsa_web_identity_token_file,
            &self.wi.irsa_role_arn,
        ) {
            let token_file_clone = token_file.clone();
            let role_arn_clone = role_arn.clone();
            let session_name = self.wi.irsa_role_session_name.clone();
            let sts_url = self
                .wi
                .sts_endpoint
                .clone()
                .unwrap_or_else(|| format!("https://sts.{}.amazonaws.com/", self.cfg.region));
            return self.cred_cache.get_or_refresh_now(|now| {
                fetch_aws_irsa_credentials(
                    &sts_url,
                    &token_file_clone,
                    &role_arn_clone,
                    &session_name,
                    now,
                )
            });
        }
        Err(
            "AWS S3 credentials not configured (provide static keys, EKS Pod Identity, or IRSA)"
                .to_string(),
        )
    }

    /// Computes AWS Signature Version 4 `Authorization` header using explicit credentials
    /// and an optional temporary STS `session_token` (`x-amz-security-token`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_sigv4_with_credentials(
        access_key_id: &str,
        secret_access_key: &str,
        session_token: Option<&str>,
        region: &str,
        method: &str,
        host: &str,
        canonical_uri: &str,
        payload_sha256: &str,
        amz_date: &str,
    ) -> String {
        let date_stamp = &amz_date[..8];
        let clean_token = session_token.map(str::trim).filter(|t| !t.is_empty());
        let (canonical_headers, signed_headers) = if let Some(tok) = clean_token {
            (
                format!(
                    "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\nx-amz-security-token:{}\n",
                    host, payload_sha256, amz_date, tok
                ),
                "host;x-amz-content-sha256;x-amz-date;x-amz-security-token",
            )
        } else {
            (
                format!(
                    "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
                    host, payload_sha256, amz_date
                ),
                "host;x-amz-content-sha256;x-amz-date",
            )
        };
        let canonical_request = format!(
            "{}\n{}\n\n{}\n{}\n{}",
            method, canonical_uri, canonical_headers, signed_headers, payload_sha256
        );
        let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
        let credential_scope = format!("{}/{}/s3/aws4_request", date_stamp, region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            amz_date, credential_scope, canonical_request_hash
        );

        let k_secret = format!("AWS4{}", secret_access_key);
        let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
        let k_region = hmac_sha256(&k_date, region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let sig_bytes = hmac_sha256(&k_signing, string_to_sign.as_bytes());
        let signature = hex_encode(&sig_bytes);

        format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            access_key_id, credential_scope, signed_headers, signature
        )
    }

    /// Computes AWS Signature Version 4 `Authorization` header, `x-amz-date`, and `x-amz-content-sha256`.
    pub fn sign_sigv4(
        &self,
        method: &str,
        host: &str,
        canonical_uri: &str,
        payload_sha256: &str,
        amz_date: &str,
    ) -> String {
        Self::sign_sigv4_with_credentials(
            &self.cfg.access_key_id,
            &self.cfg.secret_access_key,
            self.wi.static_session_token.as_deref(),
            &self.cfg.region,
            method,
            host,
            canonical_uri,
            payload_sha256,
            amz_date,
        )
    }

    fn build_signed_headers(
        &self,
        method: &str,
        host: &str,
        canonical_uri: &str,
        payload_hash: &str,
        extra: Vec<(String, String)>,
    ) -> Result<Vec<(String, String)>, String> {
        let creds = self.resolve_credentials()?;
        let amz_date = utc_amz_date();
        let auth = Self::sign_sigv4_with_credentials(
            &creds.access_key_id,
            &creds.secret_access_key,
            creds.session_token.as_deref(),
            &self.cfg.region,
            method,
            host,
            canonical_uri,
            payload_hash,
            &amz_date,
        );
        let mut headers = vec![
            ("Authorization".to_string(), auth),
            ("x-amz-date".to_string(), amz_date),
            ("x-amz-content-sha256".to_string(), payload_hash.to_string()),
        ];
        if let Some(ref tok) = creds.session_token {
            if !tok.trim().is_empty() {
                headers.push(("X-Amz-Security-Token".to_string(), tok.trim().to_string()));
            }
        }
        headers.extend(extra);
        Ok(headers)
    }

    fn build_url_and_uri(&self, storage_key: &str) -> (String, String) {
        if self.cfg.path_style {
            let uri = format!("/{}/{}", self.cfg.bucket, storage_key);
            (format!("{}{}", self.cfg.endpoint, uri), uri)
        } else {
            let uri = format!("/{}", storage_key);
            let (scheme, rest) = self
                .cfg
                .endpoint
                .split_once("://")
                .unwrap_or(("https", &self.cfg.endpoint));
            (
                format!("{}://{}.{}{}", scheme, self.cfg.bucket, rest, uri),
                uri,
            )
        }
    }
}

impl FileBlobBackend for S3FileBlobBackend {
    fn backend_name(&self) -> &'static str {
        "s3"
    }

    fn put_bytes(&self, storage_key: &str, data: &[u8], content_type: &str) -> Result<(), String> {
        let (url, uri) = self.build_url_and_uri(storage_key);
        let parsed = ParsedHttpUrl::parse(&url)?;
        let payload_hash = sha256_hex(data);
        let headers = self.build_signed_headers(
            "PUT",
            &parsed.host_header,
            &uri,
            &payload_hash,
            vec![("Content-Type".to_string(), content_type.to_string())],
        )?;
        let (status, _) = http_blob_request(&parsed, "PUT", &headers, data)?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(format!("S3 PUT {} failed with HTTP {}", url, status))
        }
    }

    fn get_bytes(&self, storage_key: &str) -> Result<Vec<u8>, String> {
        let (url, uri) = self.build_url_and_uri(storage_key);
        let parsed = ParsedHttpUrl::parse(&url)?;
        let payload_hash = sha256_hex(b"");
        let headers =
            self.build_signed_headers("GET", &parsed.host_header, &uri, &payload_hash, Vec::new())?;
        let (status, body) = http_blob_request(&parsed, "GET", &headers, b"")?;
        if (200..300).contains(&status) {
            Ok(body)
        } else {
            Err(format!("S3 GET {} failed with HTTP {}", url, status))
        }
    }

    fn get_range(&self, storage_key: &str, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let (url, uri) = self.build_url_and_uri(storage_key);
        let parsed = ParsedHttpUrl::parse(&url)?;
        let payload_hash = sha256_hex(b"");
        let end = offset.saturating_add(len as u64).saturating_sub(1);
        let headers = self.build_signed_headers(
            "GET",
            &parsed.host_header,
            &uri,
            &payload_hash,
            vec![("Range".to_string(), format!("bytes={}-{}", offset, end))],
        )?;
        let (status, body) = http_blob_request(&parsed, "GET", &headers, b"")?;
        if status == 206 || status == 200 {
            if status == 200 {
                let s = (offset as usize).min(body.len());
                let e = s.saturating_add(len).min(body.len());
                return Ok(body[s..e].to_vec());
            }
            Ok(body)
        } else {
            Err(format!("S3 GET Range {} failed with HTTP {}", url, status))
        }
    }

    fn delete(&self, storage_key: &str) -> Result<(), String> {
        let (url, uri) = self.build_url_and_uri(storage_key);
        let parsed = ParsedHttpUrl::parse(&url)?;
        let payload_hash = sha256_hex(b"");
        let headers = self.build_signed_headers(
            "DELETE",
            &parsed.host_header,
            &uri,
            &payload_hash,
            Vec::new(),
        )?;
        let (status, _) = http_blob_request(&parsed, "DELETE", &headers, b"")?;
        if (200..300).contains(&status) || status == 404 {
            Ok(())
        } else {
            Err(format!("S3 DELETE {} failed with HTTP {}", url, status))
        }
    }
}

fn fetch_aws_eks_pod_identity(
    credentials_uri: &str,
    auth_token_file: Option<&str>,
    now_secs: u64,
) -> Result<(AwsCredentials, u64), String> {
    let mut headers = Vec::new();
    if let Some(path) = auth_token_file {
        let tok = fs::read_to_string(path).map_err(|e| {
            format!(
                "Failed to read AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE '{}': {}",
                path, e
            )
        })?;
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            headers.push(("Authorization".to_string(), trimmed.to_string()));
        }
    }
    let (status, _resp_headers, resp_bytes) =
        http_blob_exchange(credentials_uri, "GET", &headers, b"", 0)?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "AWS EKS Pod Identity endpoint returned HTTP {}: {}",
            status,
            String::from_utf8_lossy(&resp_bytes)
        ));
    }
    let resp_str = String::from_utf8(resp_bytes)
        .map_err(|e| format!("Invalid UTF-8 from EKS Pod Identity endpoint: {}", e))?;
    let json = crate::json::JsonValue::parse(&resp_str)
        .map_err(|e| format!("Invalid JSON from EKS Pod Identity endpoint: {}", e))?;
    let access_key_id = json
        .get("AccessKeyId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing 'AccessKeyId' in EKS Pod Identity response".to_string())?
        .to_string();
    let secret_access_key = json
        .get("SecretAccessKey")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing 'SecretAccessKey' in EKS Pod Identity response".to_string())?
        .to_string();
    let session_token = json
        .get("Token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let expires_at = json
        .get("Expiration")
        .and_then(|v| v.as_str())
        .and_then(parse_iso8601_epoch)
        .unwrap_or_else(|| now_secs.saturating_add(3600));
    Ok((
        AwsCredentials {
            access_key_id,
            secret_access_key,
            session_token,
        },
        expires_at,
    ))
}

fn fetch_aws_irsa_credentials(
    sts_url: &str,
    web_identity_token_file: &str,
    role_arn: &str,
    role_session_name: &str,
    now_secs: u64,
) -> Result<(AwsCredentials, u64), String> {
    let raw_token = fs::read_to_string(web_identity_token_file).map_err(|e| {
        format!(
            "Failed to read AWS_WEB_IDENTITY_TOKEN_FILE '{}': {}",
            web_identity_token_file, e
        )
    })?;
    let web_identity_token = raw_token.trim();
    if web_identity_token.is_empty() {
        return Err(format!(
            "AWS_WEB_IDENTITY_TOKEN_FILE '{}' is empty",
            web_identity_token_file
        ));
    }
    let body = format!(
        "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn={}&RoleSessionName={}&WebIdentityToken={}",
        url_form_encode(role_arn),
        url_form_encode(role_session_name),
        url_form_encode(web_identity_token)
    );
    let headers = vec![(
        "Content-Type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )];
    let (status, _resp_headers, resp_bytes) =
        http_blob_exchange(sts_url, "POST", &headers, body.as_bytes(), 0)?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "AWS STS AssumeRoleWithWebIdentity failed with HTTP {}: {}",
            status,
            String::from_utf8_lossy(&resp_bytes)
        ));
    }
    let xml = String::from_utf8(resp_bytes)
        .map_err(|e| format!("Invalid UTF-8 from AWS STS response: {}", e))?;
    let access_key_id = extract_xml_tag(&xml, "AccessKeyId")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing <AccessKeyId> in AWS STS XML response".to_string())?;
    let secret_access_key = extract_xml_tag(&xml, "SecretAccessKey")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing <SecretAccessKey> in AWS STS XML response".to_string())?;
    let session_token = extract_xml_tag(&xml, "SessionToken").filter(|s| !s.is_empty());
    let expires_at = extract_xml_tag(&xml, "Expiration")
        .as_deref()
        .and_then(parse_iso8601_epoch)
        .unwrap_or_else(|| now_secs.saturating_add(3600));
    Ok((
        AwsCredentials {
            access_key_id,
            secret_access_key,
            session_token,
        },
        expires_at,
    ))
}

// ============================================================================
// 4. Google Cloud Storage (GCS) Native REST Backend
// ============================================================================

#[derive(Clone, Debug)]
pub struct GcsBlobConfig {
    pub endpoint: String,
    pub bucket: String,
    pub bearer_token: String,
    pub sa_key_file: Option<String>,
}

impl GcsBlobConfig {
    pub fn from_env() -> Self {
        let sa_key_file = env::var("OMNI_GCS_SA_KEY_FILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let bearer_token = env::var("OMNI_GCS_TOKEN").unwrap_or_default();
        Self {
            endpoint: env::var("OMNI_GCS_ENDPOINT")
                .unwrap_or_else(|_| "https://storage.googleapis.com".to_string())
                .trim_end_matches('/')
                .to_string(),
            bucket: env::var("OMNI_GCS_BUCKET").unwrap_or_else(|_| "omni-mcp-blobs".to_string()),
            bearer_token,
            sa_key_file,
        }
    }
}

pub struct GcsFileBlobBackend {
    pub cfg: GcsBlobConfig,
    gke_metadata_host: Option<String>,
    enable_gke_metadata: bool,
    token_cache: CachedCredential<String>,
}

impl GcsFileBlobBackend {
    pub fn new(cfg: GcsBlobConfig) -> Self {
        Self {
            cfg,
            gke_metadata_host: None,
            enable_gke_metadata: false,
            token_cache: CachedCredential::new(),
        }
    }

    /// Creates a GCS backend from environment variables, supporting:
    /// 1. Static `OMNI_GCS_TOKEN`
    /// 2. Auto-refreshing RS256 JWT exchange via `OMNI_GCS_SA_KEY_FILE`
    /// 3. Keyless GKE Workload Identity metadata server (`GCE_METADATA_HOST` / `169.254.169.254`)
    pub fn from_env() -> Self {
        let gke_metadata_host = env::var("GCE_METADATA_HOST")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            cfg: GcsBlobConfig::from_env(),
            gke_metadata_host,
            enable_gke_metadata: true,
            token_cache: CachedCredential::new(),
        }
    }

    /// Enables GKE Workload Identity metadata server fallback with an optional custom host
    /// (defaults to `169.254.169.254`).
    pub fn with_gke_metadata_host(mut self, host: Option<String>) -> Self {
        self.gke_metadata_host = host.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        self.enable_gke_metadata = true;
        self
    }

    /// Resolves a valid GCS Bearer token with automatic pre-expiry refresh.
    pub fn resolve_bearer_token(&self) -> Result<Option<String>, String> {
        if !self.cfg.bearer_token.trim().is_empty() {
            return Ok(Some(self.cfg.bearer_token.clone()));
        }
        if let Some(ref key_path) = self.cfg.sa_key_file {
            let kp = key_path.clone();
            return self
                .token_cache
                .get_or_refresh_now(|now| exchange_gcs_sa_key_file_with_expiry(&kp, now))
                .map(Some);
        }
        if self.enable_gke_metadata {
            let host = self.gke_metadata_host.clone();
            return self
                .token_cache
                .get_or_refresh_now(|now| fetch_gke_metadata_token(host.as_deref(), now))
                .map(Some);
        }
        Ok(None)
    }

    fn object_url(&self, storage_key: &str) -> String {
        format!("{}/{}/{}", self.cfg.endpoint, self.cfg.bucket, storage_key)
    }

    fn auth_headers(&self) -> Result<Vec<(String, String)>, String> {
        match self.resolve_bearer_token()? {
            Some(tok) if !tok.is_empty() => Ok(vec![(
                "Authorization".to_string(),
                format!("Bearer {}", tok),
            )]),
            _ => Ok(Vec::new()),
        }
    }
}

impl FileBlobBackend for GcsFileBlobBackend {
    fn backend_name(&self) -> &'static str {
        "gcs"
    }

    fn put_bytes(&self, storage_key: &str, data: &[u8], content_type: &str) -> Result<(), String> {
        let parsed = ParsedHttpUrl::parse(&self.object_url(storage_key))?;
        let mut headers = self.auth_headers()?;
        headers.push(("Content-Type".to_string(), content_type.to_string()));
        let (status, _) = http_blob_request(&parsed, "PUT", &headers, data)?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(format!("GCS PUT failed with HTTP {}", status))
        }
    }

    fn get_bytes(&self, storage_key: &str) -> Result<Vec<u8>, String> {
        let parsed = ParsedHttpUrl::parse(&self.object_url(storage_key))?;
        let headers = self.auth_headers()?;
        let (status, body) = http_blob_request(&parsed, "GET", &headers, b"")?;
        if (200..300).contains(&status) {
            Ok(body)
        } else {
            Err(format!("GCS GET failed with HTTP {}", status))
        }
    }

    fn get_range(&self, storage_key: &str, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let parsed = ParsedHttpUrl::parse(&self.object_url(storage_key))?;
        let mut headers = self.auth_headers()?;
        let end = offset.saturating_add(len as u64).saturating_sub(1);
        headers.push(("Range".to_string(), format!("bytes={}-{}", offset, end)));
        let (status, body) = http_blob_request(&parsed, "GET", &headers, b"")?;
        if status == 206 || status == 200 {
            if status == 200 {
                let s = (offset as usize).min(body.len());
                let e = s.saturating_add(len).min(body.len());
                return Ok(body[s..e].to_vec());
            }
            Ok(body)
        } else {
            Err(format!("GCS GET Range failed with HTTP {}", status))
        }
    }

    fn delete(&self, storage_key: &str) -> Result<(), String> {
        let parsed = ParsedHttpUrl::parse(&self.object_url(storage_key))?;
        let headers = self.auth_headers()?;
        let (status, _) = http_blob_request(&parsed, "DELETE", &headers, b"")?;
        if (200..300).contains(&status) || status == 404 {
            Ok(())
        } else {
            Err(format!("GCS DELETE failed with HTTP {}", status))
        }
    }
}

/// Strictly isolated GKE Workload Identity / GCE metadata token fetcher.
/// Connects exclusively to `GCE_METADATA_HOST` (or `169.254.169.254`), sends
/// `Metadata-Flavor: Google`, and never follows redirects.
fn fetch_gke_metadata_token(
    metadata_host: Option<&str>,
    now_secs: u64,
) -> Result<(String, u64), String> {
    let raw_host = metadata_host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("169.254.169.254");
    let clean_host = raw_host
        .strip_prefix("http://")
        .or_else(|| raw_host.strip_prefix("https://"))
        .unwrap_or(raw_host)
        .trim_end_matches('/');
    if clean_host.contains('/') || clean_host.contains('@') || clean_host.contains('?') {
        return Err(format!("Invalid GCE_METADATA_HOST '{}'", raw_host));
    }
    let url = format!(
        "http://{}/computeMetadata/v1/instance/service-accounts/default/token",
        clean_host
    );
    let headers = vec![("Metadata-Flavor".to_string(), "Google".to_string())];
    let (status, _resp_headers, resp_bytes) = http_blob_exchange(&url, "GET", &headers, b"", 0)?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "GKE metadata server returned HTTP {}: {}",
            status,
            String::from_utf8_lossy(&resp_bytes)
        ));
    }
    let resp_str = String::from_utf8(resp_bytes)
        .map_err(|e| format!("Invalid UTF-8 from GKE metadata server: {}", e))?;
    let json = crate::json::JsonValue::parse(&resp_str)
        .map_err(|e| format!("Invalid JSON from GKE metadata server: {}", e))?;
    let token = json
        .get("access_token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing 'access_token' in GKE metadata token response".to_string())?
        .to_string();
    let expires_in = json
        .get("expires_in")
        .and_then(|v| v.as_i64())
        .filter(|&n| n > 0)
        .map(|n| n as u64)
        .unwrap_or(3600);
    Ok((token, now_secs.saturating_add(expires_in)))
}

// ============================================================================
// 5. Microsoft Azure Blob Storage (SharedKey HMAC-SHA256 / SAS / Bearer)
// ============================================================================

#[derive(Clone, Debug)]
pub struct AzureBlobConfig {
    pub endpoint: String,
    pub account: String,
    pub container: String,
    pub shared_key_base64: Option<String>,
    pub sas_token: Option<String>,
    pub bearer_token: Option<String>,
}

impl AzureBlobConfig {
    pub fn from_env() -> Self {
        let account =
            env::var("OMNI_AZURE_STORAGE_ACCOUNT").unwrap_or_else(|_| "omnimcp".to_string());
        let container =
            env::var("OMNI_AZURE_CONTAINER").unwrap_or_else(|_| "omni-mcp-blobs".to_string());
        let endpoint = env::var("OMNI_AZURE_ENDPOINT")
            .unwrap_or_else(|_| format!("https://{}.blob.core.windows.net", account))
            .trim_end_matches('/')
            .to_string();
        Self {
            endpoint,
            account,
            container,
            shared_key_base64: env::var("OMNI_AZURE_SHARED_KEY")
                .ok()
                .filter(|s| !s.is_empty()),
            sas_token: env::var("OMNI_AZURE_SAS_TOKEN")
                .ok()
                .filter(|s| !s.is_empty()),
            bearer_token: env::var("OMNI_AZURE_BEARER_TOKEN")
                .ok()
                .filter(|s| !s.is_empty()),
        }
    }
}

#[derive(Clone, Debug)]
struct AzureWorkloadIdentityConfig {
    client_id: Option<String>,
    tenant_id: Option<String>,
    federated_token_file: Option<String>,
    authority_host: String,
}

impl Default for AzureWorkloadIdentityConfig {
    fn default() -> Self {
        Self {
            client_id: None,
            tenant_id: None,
            federated_token_file: None,
            authority_host: "https://login.microsoftonline.com".to_string(),
        }
    }
}

impl AzureWorkloadIdentityConfig {
    fn from_env() -> Self {
        let non_empty = |k: &str| {
            env::var(k)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        Self {
            client_id: non_empty("AZURE_CLIENT_ID"),
            tenant_id: non_empty("AZURE_TENANT_ID"),
            federated_token_file: non_empty("AZURE_FEDERATED_TOKEN_FILE"),
            authority_host: non_empty("AZURE_AUTHORITY_HOST")
                .unwrap_or_else(|| "https://login.microsoftonline.com".to_string())
                .trim_end_matches('/')
                .to_string(),
        }
    }
}

pub struct AzureFileBlobBackend {
    pub cfg: AzureBlobConfig,
    wi: AzureWorkloadIdentityConfig,
    token_cache: CachedCredential<String>,
}

impl AzureFileBlobBackend {
    pub fn new(cfg: AzureBlobConfig) -> Self {
        Self {
            cfg,
            wi: AzureWorkloadIdentityConfig::default(),
            token_cache: CachedCredential::new(),
        }
    }

    /// Creates an Azure Blob backend from environment variables, automatically enabling
    /// AKS Workload Identity (`AZURE_CLIENT_ID` + `AZURE_TENANT_ID` + `AZURE_FEDERATED_TOKEN_FILE`).
    pub fn from_env() -> Self {
        Self {
            cfg: AzureBlobConfig::from_env(),
            wi: AzureWorkloadIdentityConfig::from_env(),
            token_cache: CachedCredential::new(),
        }
    }

    pub fn with_aks_workload_identity(
        mut self,
        client_id: impl Into<String>,
        tenant_id: impl Into<String>,
        federated_token_file: impl Into<String>,
        authority_host: Option<String>,
    ) -> Self {
        self.wi.client_id = Some(client_id.into());
        self.wi.tenant_id = Some(tenant_id.into());
        self.wi.federated_token_file = Some(federated_token_file.into());
        if let Some(host) = authority_host {
            let trimmed = host.trim().trim_end_matches('/').to_string();
            if !trimmed.is_empty() {
                self.wi.authority_host = trimmed;
            }
        }
        self
    }

    /// Resolves an AKS Workload Identity OAuth2 Bearer token if configured.
    pub fn resolve_aks_bearer_token(&self) -> Result<Option<String>, String> {
        let (Some(ref client_id), Some(ref tenant_id), Some(ref token_file)) = (
            &self.wi.client_id,
            &self.wi.tenant_id,
            &self.wi.federated_token_file,
        ) else {
            return Ok(None);
        };
        let cid = client_id.clone();
        let tid = tenant_id.clone();
        let tf = token_file.clone();
        let auth_host = self.wi.authority_host.clone();
        self.token_cache
            .get_or_refresh_now(|now| {
                fetch_azure_aks_workload_token(&auth_host, &tid, &cid, &tf, now)
            })
            .map(Some)
    }

    /// Computes Azure Blob Storage `SharedKey` HMAC-SHA256 Authorization header.
    pub fn sign_shared_key(
        &self,
        method: &str,
        content_length: Option<usize>,
        content_type: &str,
        x_ms_date: &str,
        x_ms_blob_type: Option<&str>,
        storage_key: &str,
    ) -> Result<String, String> {
        let key_b64 = self
            .cfg
            .shared_key_base64
            .as_deref()
            .ok_or_else(|| "OMNI_AZURE_SHARED_KEY not configured".to_string())?;
        let key_bytes = base64_decode(key_b64)
            .ok_or_else(|| "Invalid base64 in OMNI_AZURE_SHARED_KEY".to_string())?;
        let len_str = content_length
            .filter(|&n| n > 0)
            .map(|n| n.to_string())
            .unwrap_or_default();
        let mut canonical_headers = String::new();
        if let Some(bt) = x_ms_blob_type {
            canonical_headers.push_str(&format!("x-ms-blob-type:{}\n", bt));
        }
        canonical_headers.push_str(&format!("x-ms-date:{}\n", x_ms_date));
        canonical_headers.push_str("x-ms-version:2023-11-03\n");
        let canonical_resource = format!(
            "/{}/{}/{}",
            self.cfg.account, self.cfg.container, storage_key
        );
        let string_to_sign = format!(
            "{}\n\n\n{}\n\n{}\n\n\n\n\n\n\n{}{}",
            method, len_str, content_type, canonical_headers, canonical_resource
        );
        let sig = hmac_sha256(&key_bytes, string_to_sign.as_bytes());
        Ok(format!(
            "SharedKey {}:{}",
            self.cfg.account,
            base64_encode(&sig)
        ))
    }

    fn blob_url(&self, storage_key: &str) -> String {
        let base = format!(
            "{}/{}/{}",
            self.cfg.endpoint, self.cfg.container, storage_key
        );
        if let Some(ref sas) = self.cfg.sas_token {
            format!("{}?{}", base, sas.trim_start_matches('?'))
        } else {
            base
        }
    }

    fn build_headers(
        &self,
        method: &str,
        content_length: Option<usize>,
        content_type: &str,
        blob_type: Option<&str>,
        storage_key: &str,
    ) -> Result<Vec<(String, String)>, String> {
        let date = utc_rfc1123_date();
        let mut headers = vec![
            ("x-ms-date".to_string(), date.clone()),
            ("x-ms-version".to_string(), "2023-11-03".to_string()),
        ];
        if let Some(bt) = blob_type {
            headers.push(("x-ms-blob-type".to_string(), bt.to_string()));
        }
        if !content_type.is_empty() {
            headers.push(("Content-Type".to_string(), content_type.to_string()));
        }
        if let Some(ref bearer) = self.cfg.bearer_token {
            headers.push(("Authorization".to_string(), format!("Bearer {}", bearer)));
        } else if self.cfg.shared_key_base64.is_some() {
            let auth = self.sign_shared_key(
                method,
                content_length,
                content_type,
                &date,
                blob_type,
                storage_key,
            )?;
            headers.push(("Authorization".to_string(), auth));
        } else if self.cfg.sas_token.is_none() {
            if let Some(bearer) = self.resolve_aks_bearer_token()? {
                headers.push(("Authorization".to_string(), format!("Bearer {}", bearer)));
            }
        }
        Ok(headers)
    }
}

fn fetch_azure_aks_workload_token(
    authority_host: &str,
    tenant_id: &str,
    client_id: &str,
    federated_token_file: &str,
    now_secs: u64,
) -> Result<(String, u64), String> {
    let raw_assertion = fs::read_to_string(federated_token_file).map_err(|e| {
        format!(
            "Failed to read AZURE_FEDERATED_TOKEN_FILE '{}': {}",
            federated_token_file, e
        )
    })?;
    let assertion = raw_assertion.trim();
    if assertion.is_empty() {
        return Err(format!(
            "AZURE_FEDERATED_TOKEN_FILE '{}' is empty",
            federated_token_file
        ));
    }
    let url = format!(
        "{}/{}/oauth2/v2.0/token",
        authority_host.trim_end_matches('/'),
        tenant_id.trim_matches('/')
    );
    let body = format!(
        "grant_type=client_credentials&client_id={}&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion={}&scope=https%3A%2F%2Fstorage.azure.com%2F.default",
        url_form_encode(client_id),
        url_form_encode(assertion)
    );
    let headers = vec![(
        "Content-Type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )];
    let (status, _resp_headers, resp_bytes) =
        http_blob_exchange(&url, "POST", &headers, body.as_bytes(), 0)?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "Azure AKS Workload Identity token exchange failed with HTTP {}: {}",
            status,
            String::from_utf8_lossy(&resp_bytes)
        ));
    }
    let resp_str = String::from_utf8(resp_bytes)
        .map_err(|e| format!("Invalid UTF-8 from Azure Entra token endpoint: {}", e))?;
    let json = crate::json::JsonValue::parse(&resp_str)
        .map_err(|e| format!("Invalid JSON from Azure Entra token endpoint: {}", e))?;
    let token = json
        .get("access_token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing 'access_token' in Azure Entra token response".to_string())?
        .to_string();
    let expires_in = json
        .get("expires_in")
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
        })
        .filter(|&n| n > 0)
        .map(|n| n as u64)
        .unwrap_or(3600);
    Ok((token, now_secs.saturating_add(expires_in)))
}

impl FileBlobBackend for AzureFileBlobBackend {
    fn backend_name(&self) -> &'static str {
        "azure"
    }

    fn put_bytes(&self, storage_key: &str, data: &[u8], content_type: &str) -> Result<(), String> {
        let parsed = ParsedHttpUrl::parse(&self.blob_url(storage_key))?;
        let headers = self.build_headers(
            "PUT",
            Some(data.len()),
            content_type,
            Some("BlockBlob"),
            storage_key,
        )?;
        let (status, _) = http_blob_request(&parsed, "PUT", &headers, data)?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(format!("Azure PUT failed with HTTP {}", status))
        }
    }

    fn get_bytes(&self, storage_key: &str) -> Result<Vec<u8>, String> {
        let parsed = ParsedHttpUrl::parse(&self.blob_url(storage_key))?;
        let headers = self.build_headers("GET", None, "", None, storage_key)?;
        let (status, body) = http_blob_request(&parsed, "GET", &headers, b"")?;
        if (200..300).contains(&status) {
            Ok(body)
        } else {
            Err(format!("Azure GET failed with HTTP {}", status))
        }
    }

    fn delete(&self, storage_key: &str) -> Result<(), String> {
        let parsed = ParsedHttpUrl::parse(&self.blob_url(storage_key))?;
        let headers = self.build_headers("DELETE", None, "", None, storage_key)?;
        let (status, _) = http_blob_request(&parsed, "DELETE", &headers, b"")?;
        if (200..300).contains(&status) || status == 404 {
            Ok(())
        } else {
            Err(format!("Azure DELETE failed with HTTP {}", status))
        }
    }
}

// ============================================================================
// 6. Generic HTTP / WebDAV Backend
// ============================================================================

#[derive(Clone, Debug)]
pub struct HttpBlobConfig {
    pub base_url: String,
    pub auth_header: Option<String>,
}

impl HttpBlobConfig {
    pub fn from_env() -> Self {
        let raw_auth = env::var("OMNI_HTTP_BLOB_AUTH")
            .ok()
            .filter(|s| !s.is_empty());
        let resolved_auth = raw_auth.map(|val| {
            if let Some(env_name) = val.strip_prefix("{env:").and_then(|s| s.strip_suffix('}')) {
                env::var(env_name).unwrap_or_default()
            } else {
                val
            }
        });
        Self {
            base_url: env::var("OMNI_HTTP_BLOB_BASE_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:9000/blobs".to_string())
                .trim_end_matches('/')
                .to_string(),
            auth_header: resolved_auth.filter(|s| !s.is_empty()),
        }
    }
}

pub struct HttpFileBlobBackend {
    pub cfg: HttpBlobConfig,
}

impl HttpFileBlobBackend {
    pub fn new(cfg: HttpBlobConfig) -> Self {
        Self { cfg }
    }

    fn headers(&self, content_type: Option<&str>) -> Vec<(String, String)> {
        let mut h = Vec::new();
        if let Some(ref auth) = self.cfg.auth_header {
            h.push(("Authorization".to_string(), auth.clone()));
        }
        if let Some(ct) = content_type {
            h.push(("Content-Type".to_string(), ct.to_string()));
        }
        h
    }
}

impl FileBlobBackend for HttpFileBlobBackend {
    fn backend_name(&self) -> &'static str {
        "http"
    }

    fn put_bytes(&self, storage_key: &str, data: &[u8], content_type: &str) -> Result<(), String> {
        let url = format!("{}/{}", self.cfg.base_url, storage_key);
        let parsed = ParsedHttpUrl::parse(&url)?;
        let (status, _) =
            http_blob_request(&parsed, "PUT", &self.headers(Some(content_type)), data)?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(format!("HTTP blob PUT {} failed with HTTP {}", url, status))
        }
    }

    fn get_bytes(&self, storage_key: &str) -> Result<Vec<u8>, String> {
        let url = format!("{}/{}", self.cfg.base_url, storage_key);
        let parsed = ParsedHttpUrl::parse(&url)?;
        let (status, body) = http_blob_request(&parsed, "GET", &self.headers(None), b"")?;
        if (200..300).contains(&status) {
            Ok(body)
        } else {
            Err(format!("HTTP blob GET {} failed with HTTP {}", url, status))
        }
    }

    fn get_range(&self, storage_key: &str, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let url = format!("{}/{}", self.cfg.base_url, storage_key);
        let parsed = ParsedHttpUrl::parse(&url)?;
        let mut headers = self.headers(None);
        let end = offset.saturating_add(len as u64).saturating_sub(1);
        headers.push(("Range".to_string(), format!("bytes={}-{}", offset, end)));
        let (status, body) = http_blob_request(&parsed, "GET", &headers, b"")?;
        if status == 206 || status == 200 {
            if status == 200 {
                let s = (offset as usize).min(body.len());
                let e = s.saturating_add(len).min(body.len());
                return Ok(body[s..e].to_vec());
            }
            Ok(body)
        } else {
            Err(format!(
                "HTTP blob Range {} failed with HTTP {}",
                url, status
            ))
        }
    }

    fn delete(&self, storage_key: &str) -> Result<(), String> {
        let url = format!("{}/{}", self.cfg.base_url, storage_key);
        let parsed = ParsedHttpUrl::parse(&url)?;
        let (status, _) = http_blob_request(&parsed, "DELETE", &self.headers(None), b"")?;
        if (200..300).contains(&status) || status == 404 {
            Ok(())
        } else {
            Err(format!(
                "HTTP blob DELETE {} failed with HTTP {}",
                url, status
            ))
        }
    }
}

// ============================================================================
// High-Level FileBlobStore Facade (Metadata + HMAC Tokens + Multi-Cloud Backend)
// ============================================================================

#[derive(Clone)]
pub struct FileBlobStore {
    pub backend: Arc<dyn FileBlobBackend>,
    pub registry: MCPRegistry,
    pub max_file_bytes: usize,
    pub ttl_sec: u64,
}

impl FileBlobStore {
    pub fn from_config(config: &OmniConfig, registry: MCPRegistry) -> Self {
        let backend: Arc<dyn FileBlobBackend> = match config.file_storage_backend.as_str() {
            "postgres" | "postgresql" | "db" => {
                Arc::new(PostgresFileBlobBackend::new(registry.clone()))
            }
            "s3" => Arc::new(S3FileBlobBackend::from_env()),
            "gcs" => Arc::new(GcsFileBlobBackend::from_env()),
            "azure" => Arc::new(AzureFileBlobBackend::from_env()),
            "http" | "webdav" => Arc::new(HttpFileBlobBackend::new(HttpBlobConfig::from_env())),
            _ => Arc::new(LocalFileBlobBackend::new(config.uploads_dir.clone())),
        };
        Self {
            backend,
            registry,
            max_file_bytes: config.file_upload_max_bytes,
            ttl_sec: config.file_upload_ttl_sec,
        }
    }

    pub fn with_backend(
        backend: Arc<dyn FileBlobBackend>,
        registry: MCPRegistry,
        max_file_bytes: usize,
        ttl_sec: u64,
    ) -> Self {
        Self {
            backend,
            registry,
            max_file_bytes,
            ttl_sec,
        }
    }

    /// Generates an HMAC-SHA256 signed upload/download token scoped to `(purpose, id, expires_at)`.
    pub fn sign_token_with_expiry(purpose: &str, id: &str, expires_at_epoch: u64) -> String {
        let msg = format!("omni-file:{}:{}:{}", purpose, id, expires_at_epoch);
        let mac = hmac_sha256(continuation_key().as_bytes(), msg.as_bytes());
        format!("{}.{}", expires_at_epoch, hex_encode(&mac))
    }

    /// Generates an HMAC-SHA256 signed upload/download token with a 15-minute default expiry.
    pub fn sign_token(purpose: &str, id: &str) -> String {
        let expires_at = (now_epoch_secs() as u64).saturating_add(900);
        Self::sign_token_with_expiry(purpose, id, expires_at)
    }

    /// Verifies an HMAC-SHA256 signed upload/download token and rejects expired tokens
    /// even before the background reaper removes the underlying blob.
    pub fn verify_token(purpose: &str, id: &str, token: &str) -> bool {
        let Some((exp_str, sig_hex)) = token.split_once('.') else {
            return false;
        };
        let Ok(expires_at) = exp_str.parse::<u64>() else {
            return false;
        };
        if (now_epoch_secs() as u64) > expires_at {
            return false;
        }
        let expected_full = Self::sign_token_with_expiry(purpose, id, expires_at);
        let Some((_, expected_sig)) = expected_full.split_once('.') else {
            return false;
        };
        constant_time_eq(expected_sig.as_bytes(), sig_hex.as_bytes())
    }

    /// Ingests an uploaded file payload, verifies size cap, computes SHA-256, stores in the
    /// configured `FileBlobBackend`, and persists metadata in `omni_file_blobs`.
    pub fn put_file(
        &self,
        file_id_opt: Option<String>,
        filename: &str,
        mime_type: &str,
        caller_actor: &str,
        data: &[u8],
    ) -> Result<FileBlobRecord, String> {
        if data.len() > self.max_file_bytes {
            return Err(format!(
                "Uploaded file size {} bytes exceeds maximum allowed {} bytes",
                data.len(),
                self.max_file_bytes
            ));
        }
        let file_id = file_id_opt
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("file_{}", generate_ulid()));
        let storage_key = format!("{}.blob", file_id);
        let sha256 = sha256_hex(data);
        self.backend.put_bytes(&storage_key, data, mime_type)?;

        let now = now_epoch_secs();
        let rec = FileBlobRecord {
            file_id,
            filename: filename.to_string(),
            mime_type: mime_type.to_string(),
            size_bytes: data.len() as u64,
            sha256,
            backend: self.backend.backend_name().to_string(),
            storage_key,
            caller_actor: caller_actor.to_string(),
            created_at: now,
            expires_at: now + self.ttl_sec as f64,
        };
        self.registry.save_file_blob(&rec);
        Ok(rec)
    }

    pub fn get_metadata(&self, file_id: &str) -> Option<FileBlobRecord> {
        let rec = self.registry.get_file_blob(file_id)?;
        if now_epoch_secs() > rec.expires_at {
            let _ = self.delete_file(file_id);
            return None;
        }
        Some(rec)
    }

    pub fn read_all(&self, file_id: &str) -> Result<(FileBlobRecord, Vec<u8>), String> {
        let rec = self
            .get_metadata(file_id)
            .ok_or_else(|| format!("File '{}' not found or expired", file_id))?;
        let bytes = self.backend.get_bytes(&rec.storage_key)?;
        Ok((rec, bytes))
    }

    pub fn read_range(&self, file_id: &str, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let rec = self
            .get_metadata(file_id)
            .ok_or_else(|| format!("File '{}' not found or expired", file_id))?;
        self.backend.get_range(&rec.storage_key, offset, len)
    }

    pub fn delete_file(&self, file_id: &str) -> Option<FileBlobRecord> {
        let removed = self.registry.delete_file_blob(file_id)?;
        let _ = self.backend.delete(&removed.storage_key);
        Some(removed)
    }

    pub fn purge_expired(&self) -> usize {
        let expired = self.registry.purge_expired_file_blobs(now_epoch_secs());
        for rec in &expired {
            let _ = self.backend.delete(&rec.storage_key);
        }
        expired.len()
    }
}

// ============================================================================
// Minimal Pure-Rust HTTP/1.1 Blob Client (TCP + optional rustls TLS)
// ============================================================================

#[derive(Clone, Debug)]
struct ParsedHttpUrl {
    https: bool,
    host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
}

impl ParsedHttpUrl {
    fn parse(url: &str) -> Result<Self, String> {
        let trimmed = url.trim();
        let no_frag = trimmed.split('#').next().unwrap_or(trimmed);
        let (https, rest) = if let Some(r) = no_frag.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = no_frag.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(format!("Unsupported blob URL scheme: {}", url));
        };
        let split_idx = rest.find(['/', '?']);
        let (authority, path_and_query) = match split_idx {
            Some(idx) if rest.as_bytes()[idx] == b'/' => (&rest[..idx], rest[idx..].to_string()),
            Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
            None => (rest, "/".to_string()),
        };
        if authority.is_empty() {
            return Err(format!("Missing host in URL: {}", url));
        }
        let default_port = if https { 443 } else { 80 };
        let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
            let close = after_open
                .find(']')
                .ok_or_else(|| format!("Invalid IPv6 host in URL: {}", url))?;
            let h = after_open[..close].to_string();
            let rem = &after_open[close + 1..];
            let p = if let Some(port_str) = rem.strip_prefix(':') {
                port_str
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid port in URL: {}", url))?
            } else {
                default_port
            };
            (h, p)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (
                    h.to_string(),
                    p.parse::<u16>()
                        .map_err(|_| format!("Invalid port in URL: {}", url))?,
                ),
                None => (authority.to_string(), default_port),
            }
        };
        let host_disp = if host.contains(':') {
            format!("[{}]", host)
        } else {
            host.clone()
        };
        let host_header = if port == default_port {
            host_disp
        } else {
            format!("{}:{}", host_disp, port)
        };
        Ok(Self {
            https,
            host,
            port,
            host_header,
            path_and_query,
        })
    }

    fn origin_key(&self) -> (bool, String, u16) {
        (self.https, self.host.to_ascii_lowercase(), self.port)
    }

    fn to_url_string(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        format!("{}://{}{}", scheme, self.host_header, self.path_and_query)
    }

    fn resolve_redirect(&self, location: &str) -> Result<Self, String> {
        let loc = location.trim();
        if loc.starts_with("http://") || loc.starts_with("https://") {
            return Self::parse(loc);
        }
        let scheme = if self.https { "https" } else { "http" };
        if let Some(rest) = loc.strip_prefix("//") {
            return Self::parse(&format!("{}://{}", scheme, rest));
        }
        let path = if loc.starts_with('/') {
            loc.to_string()
        } else {
            format!("/{}", loc)
        };
        Self::parse(&format!("{}://{}{}", scheme, self.host_header, path))
    }
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body (supporting chunk extensions and trailers).
pub fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut saw_terminator = false;
    while pos < raw.len() {
        let line_end = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| {
                "Malformed chunked HTTP response: missing chunk size CRLF".to_string()
            })?
            + pos;
        let size_line = std::str::from_utf8(&raw[pos..line_end])
            .map_err(|_| "Malformed chunked HTTP response: non-UTF8 chunk size".to_string())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16).map_err(|_| {
            format!(
                "Malformed chunked HTTP response: invalid hex size '{}'",
                hex_part
            )
        })?;
        pos = line_end + 2;
        if chunk_size == 0 {
            saw_terminator = true;
            break;
        }
        let end = pos
            .checked_add(chunk_size)
            .filter(|&e| e <= raw.len())
            .ok_or_else(|| {
                "Malformed chunked HTTP response: truncated chunk payload".to_string()
            })?;
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if raw.get(pos..pos + 2) != Some(b"\r\n") {
            return Err("Malformed chunked HTTP response: missing trailing CRLF".to_string());
        }
        pos += 2;
    }
    if !saw_terminator {
        return Err(
            "Malformed chunked HTTP response: missing terminating 0-length chunk".to_string(),
        );
    }
    Ok(out)
}

/// HTTP/1.1 exchange response tuple: `(status_code, lowercased_headers, decoded_body_bytes)`.
pub type HttpBlobResponse = (u16, HashMap<String, String>, Vec<u8>);

fn http_blob_exchange_once(
    url: &ParsedHttpUrl,
    method: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<HttpBlobResponse, String> {
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        method, url.path_and_query, url.host_header
    );
    if !body.is_empty() || matches!(method, "PUT" | "POST" | "PATCH") {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in headers {
        if k.contains('\r') || k.contains('\n') || v.contains('\r') || v.contains('\n') {
            return Err(format!("Invalid CRLF in HTTP header '{}'", k));
        }
        req.push_str(&format!("{}: {}\r\n", k, v));
    }
    req.push_str("\r\n");

    let addr = if url.host.contains(':') {
        format!("[{}]:{}", url.host, url.port)
    } else {
        format!("{}:{}", url.host, url.port)
    };
    let mut tcp = TcpStream::connect(&addr)
        .map_err(|e| format!("Failed to connect to blob endpoint {}: {}", addr, e))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(30)));

    let mut raw_resp = Vec::new();
    if url.https {
        #[cfg(feature = "tls-rustls")]
        {
            let tls_cfg = crate::upstream::http::default_tls_client_config();
            let server_name = rustls::pki_types::ServerName::try_from(url.host.clone())
                .map_err(|_| format!("Invalid TLS host '{}'", url.host))?;
            let conn = rustls::ClientConnection::new(tls_cfg, server_name)
                .map_err(|e| format!("TLS init error: {}", e))?;
            let mut stream = rustls::StreamOwned::new(conn, tcp);
            stream
                .write_all(req.as_bytes())
                .map_err(|e| format!("TLS write header failed: {}", e))?;
            if !body.is_empty() {
                stream
                    .write_all(body)
                    .map_err(|e| format!("TLS write body failed: {}", e))?;
            }
            let _ = stream.flush();
            let _ = stream.read_to_end(&mut raw_resp);
        }
        #[cfg(not(feature = "tls-rustls"))]
        {
            return Err("HTTPS blob storage requires the 'tls-rustls' Cargo feature".to_string());
        }
    } else {
        tcp.write_all(req.as_bytes())
            .map_err(|e| format!("TCP write header failed: {}", e))?;
        if !body.is_empty() {
            tcp.write_all(body)
                .map_err(|e| format!("TCP write body failed: {}", e))?;
        }
        let _ = tcp.flush();
        let _ = tcp.read_to_end(&mut raw_resp);
    }

    let hdr_end = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response from blob storage".to_string())?;
    let head = String::from_utf8_lossy(&raw_resp[..hdr_end]);
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let mut resp_headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            resp_headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        }
    }
    let raw_body = &raw_resp[hdr_end + 4..];
    let is_chunked = resp_headers
        .get("transfer-encoding")
        .map(|te| te.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let body_out = if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
        Vec::new()
    } else if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };
    Ok((status, resp_headers, body_out))
}

/// Full-featured pure-Rust HTTP/1.1 exchange with lowercased response header capture,
/// `Transfer-Encoding: chunked` decoding, and optional safe redirect following (stripping
/// `Authorization`, `Proxy-Authorization`, and `Cookie` headers on cross-origin redirects).
pub fn http_blob_exchange(
    url: &str,
    method: &str,
    headers: &[(String, String)],
    body: &[u8],
    max_redirects: usize,
) -> Result<HttpBlobResponse, String> {
    http_blob_exchange_inner(url, method, headers, body, max_redirects, None)
}

/// Same as `http_blob_exchange`, but additionally enforces `validate_upstream_url_and_resolve`
/// on the initial URL and EVERY redirect `Location` hop to prevent redirect-based SSRF.
pub fn http_blob_exchange_ssrf_checked(
    url: &str,
    method: &str,
    headers: &[(String, String)],
    body: &[u8],
    max_redirects: usize,
    allow_loopback: bool,
) -> Result<HttpBlobResponse, String> {
    http_blob_exchange_inner(
        url,
        method,
        headers,
        body,
        max_redirects,
        Some(allow_loopback),
    )
}

fn http_blob_exchange_inner(
    url: &str,
    method: &str,
    headers: &[(String, String)],
    body: &[u8],
    max_redirects: usize,
    ssrf_allow_loopback: Option<bool>,
) -> Result<HttpBlobResponse, String> {
    let mut current_url = ParsedHttpUrl::parse(url)?;
    if let Some(allow_loopback) = ssrf_allow_loopback {
        crate::upstream::http::validate_upstream_url_and_resolve(
            &current_url.to_url_string(),
            allow_loopback,
        )
        .map_err(|e| format!("HTTP URL failed SSRF validation: {}", e))?;
    }
    let mut current_method = method.to_string();
    let mut current_headers: Vec<(String, String)> = headers.to_vec();
    let mut current_body: Vec<u8> = body.to_vec();

    for hop in 0..=max_redirects {
        let (status, resp_headers, resp_body) = http_blob_exchange_once(
            &current_url,
            &current_method,
            &current_headers,
            &current_body,
        )?;
        if hop < max_redirects && matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = resp_headers.get("location") {
                let next_url = current_url.resolve_redirect(location)?;
                if let Some(allow_loopback) = ssrf_allow_loopback {
                    crate::upstream::http::validate_upstream_url_and_resolve(
                        &next_url.to_url_string(),
                        allow_loopback,
                    )
                    .map_err(|e| {
                        format!(
                            "HTTP redirect target '{}' failed SSRF validation: {}",
                            next_url.to_url_string(),
                            e
                        )
                    })?;
                }
                if next_url.origin_key() != current_url.origin_key() {
                    current_headers.retain(|(k, _)| {
                        !k.eq_ignore_ascii_case("authorization")
                            && !k.eq_ignore_ascii_case("proxy-authorization")
                            && !k.eq_ignore_ascii_case("cookie")
                    });
                }
                if status == 303
                    || ((status == 301 || status == 302)
                        && current_method.eq_ignore_ascii_case("POST"))
                {
                    current_method = "GET".to_string();
                    current_body.clear();
                    current_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
                }
                current_url = next_url;
                continue;
            }
        }
        return Ok((status, resp_headers, resp_body));
    }
    Err(format!("Too many HTTP redirects (max {})", max_redirects))
}

fn http_blob_request(
    url: &ParsedHttpUrl,
    method: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let (status, _headers, resp_body) = http_blob_exchange_once(url, method, headers, body)?;
    Ok((status, resp_body))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4);
    let mut val = 0u32;
    let mut valb = -8i32;
    for b in cleaned.bytes() {
        if b == b'=' {
            break;
        }
        let d = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        val = (val << 6) | d;
        valb += 6;
        if valb >= 0 {
            out.push(((val >> valb) & 0xFF) as u8);
            valb -= 8;
        }
    }
    Some(out)
}

/// Converts current UTC epoch into `(year, month, day, hour, min, sec, weekday)`.
fn utc_components() -> (i32, u32, u32, u32, u32, u32, u32) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hour = (rem / 3600) as u32;
    let min = ((rem % 3600) / 60) as u32;
    let sec = (rem % 60) as u32;
    let weekday = ((days + 4).rem_euclid(7)) as u32; // 0 = Sun
                                                     // Howard Hinnant civil-from-days algorithm
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m, d, hour, min, sec, weekday)
}

fn utc_amz_date() -> String {
    let (y, m, d, h, min, s, _) = utc_components();
    format!("{:04}{:02}{:02}T{:02}{:02}{:02}Z", y, m, d, h, min, s)
}

fn utc_rfc1123_date() -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, m, d, h, min, s, wd) = utc_components();
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DAYS[(wd as usize) % 7],
        d,
        MONTHS[((m.saturating_sub(1)) as usize) % 12],
        y,
        h,
        min,
        s
    )
}

fn base64url_encode(bytes: &[u8]) -> String {
    base64_encode(bytes)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

/// Builds a signed RS256 JWT assertion for Google Cloud Service Account OAuth2 token exchange.
#[cfg(feature = "tls-rustls")]
pub fn build_gcs_jwt_assertion(
    client_email: &str,
    private_key_pem: &str,
    token_uri: &str,
    now_secs: u64,
) -> Result<String, String> {
    use ring::rand::SystemRandom;
    use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};

    let pem_body: String = private_key_pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("-----BEGIN") && !l.starts_with("-----END") && !l.is_empty())
        .collect();
    let pkcs8_der = base64_decode(&pem_body)
        .ok_or_else(|| "Invalid base64 in GCS service account private_key PEM".to_string())?;
    let key_pair = RsaKeyPair::from_pkcs8(&pkcs8_der)
        .map_err(|e| format!("Invalid PKCS#8 RSA private_key: {}", e))?;

    let header_json = r#"{"alg":"RS256","typ":"JWT"}"#;
    let claims_json = crate::json::JsonValue::Object(vec![
        (
            "iss".to_string(),
            crate::json::JsonValue::from(client_email),
        ),
        (
            "scope".to_string(),
            crate::json::JsonValue::from("https://www.googleapis.com/auth/devstorage.read_write"),
        ),
        ("aud".to_string(), crate::json::JsonValue::from(token_uri)),
        (
            "iat".to_string(),
            crate::json::JsonValue::from(now_secs as i64),
        ),
        (
            "exp".to_string(),
            crate::json::JsonValue::from((now_secs + 3600) as i64),
        ),
    ])
    .to_string_compact();

    let signing_input = format!(
        "{}.{}",
        base64url_encode(header_json.as_bytes()),
        base64url_encode(claims_json.as_bytes())
    );
    let rng = SystemRandom::new();
    let mut sig = vec![0u8; key_pair.public().modulus_len()];
    key_pair
        .sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
        .map_err(|e| format!("RSA-SHA256 JWT signing failed: {}", e))?;

    Ok(format!("{}.{}", signing_input, base64url_encode(&sig)))
}

#[cfg(feature = "tls-rustls")]
fn exchange_gcs_sa_key_file_with_expiry(
    sa_key_path: &str,
    now_secs: u64,
) -> Result<(String, u64), String> {
    let raw = fs::read_to_string(sa_key_path).map_err(|e| {
        format!(
            "Failed to read OMNI_GCS_SA_KEY_FILE '{}': {}",
            sa_key_path, e
        )
    })?;
    let parsed = crate::json::JsonValue::parse(&raw)
        .map_err(|e| format!("Invalid JSON in OMNI_GCS_SA_KEY_FILE: {}", e))?;
    let client_email = parsed
        .get("client_email")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing 'client_email' in GCS service account JSON".to_string())?;
    let private_key = parsed
        .get("private_key")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing 'private_key' in GCS service account JSON".to_string())?;
    let token_uri = parsed
        .get("token_uri")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("https://oauth2.googleapis.com/token");

    let jwt = build_gcs_jwt_assertion(client_email, private_key, token_uri, now_secs)?;
    let form_body = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={}",
        jwt
    );
    let headers = vec![(
        "Content-Type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )];
    let (status, _resp_headers, resp_bytes) =
        http_blob_exchange(token_uri, "POST", &headers, form_body.as_bytes(), 0)?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "GCS OAuth2 token exchange failed with HTTP {}: {}",
            status,
            String::from_utf8_lossy(&resp_bytes)
        ));
    }
    let resp_str = String::from_utf8(resp_bytes)
        .map_err(|e| format!("Invalid UTF-8 from GCS OAuth2 token endpoint: {}", e))?;
    let resp_json = crate::json::JsonValue::parse(&resp_str)?;
    let token = resp_json
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| "Missing 'access_token' in GCS OAuth2 token response".to_string())?;
    let expires_in = resp_json
        .get("expires_in")
        .and_then(|v| v.as_i64())
        .filter(|&n| n > 0)
        .map(|n| n as u64)
        .unwrap_or(3600);
    Ok((token, now_secs.saturating_add(expires_in)))
}

#[cfg(not(feature = "tls-rustls"))]
fn exchange_gcs_sa_key_file_with_expiry(
    _sa_key_path: &str,
    _now_secs: u64,
) -> Result<(String, u64), String> {
    let _ = base64url_encode(&[]);
    Err("OMNI_GCS_SA_KEY_FILE requires the 'tls-rustls' feature".to_string())
}
