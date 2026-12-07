//! Decoupled async VFS backend trait and request/response types.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use crate::json::JsonValue;
use crate::ToolOutput;

/// Boxed `Send` future used by [`VfsBackend`] for Edition 2021 object-safety.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Structured tool invocation request forwarded from the VFS layer to a backend.
#[derive(Clone, Debug)]
pub struct ToolCallRequest {
    pub name: String,
    pub arguments: JsonValue,
    pub timeout: Option<Duration>,
    pub projection: Option<Vec<String>>,
}

/// Skill bundle entry discovered from `skills/list` (SEP-2640).
#[derive(Clone, Debug, Default)]
pub struct SkillEntry {
    /// Entry URI (e.g. `skill://<slug>/SKILL.md`).
    pub uri: String,
    /// Optional parsed frontmatter (`{ "name": ..., "description": ... }`).
    pub frontmatter: Option<JsonValue>,
    /// Resource descriptors belonging to this skill (`uri`, `name`, `mimeType`, `size`, `digest`).
    pub resources: Vec<JsonValue>,
}

/// Full catalog snapshot returned by a backend during mount discovery.
#[derive(Clone, Debug, Default)]
pub struct CatalogSnapshot {
    pub tools: Vec<JsonValue>,
    pub resources: Vec<JsonValue>,
    pub skills: Vec<SkillEntry>,
}

/// Raw resource bytes and metadata returned by [`VfsBackend::read_resource`].
#[derive(Clone, Debug)]
pub struct ResourcePayload {
    pub bytes: Vec<u8>,
    pub mime: Option<String>,
    pub ttl: Option<Duration>,
}

/// Decoupled async backend implemented by both in-process `OmniGatewayVfsBackend`
/// and remote `RemoteMcpVfsBackend`.
pub trait VfsBackend: Send + Sync {
    fn server_name(&self) -> &str;

    fn discover_catalog(&self) -> BoxFuture<'_, Result<CatalogSnapshot, String>>;

    fn read_resource<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<ResourcePayload, String>>;

    fn call_tool(&self, req: ToolCallRequest) -> BoxFuture<'_, Result<ToolOutput, String>>;

    /// Optional semantic search hook invoked by `search --semantic <query>`.
    fn semantic_search<'a>(
        &'a self,
        _query: &'a str,
        _limit: usize,
    ) -> BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}
