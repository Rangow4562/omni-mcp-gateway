#![forbid(unsafe_code)]

//! Pure-safe, Edition 2021 read-only virtual filesystem semantics for OmniMCP.
//! Adapted from OpenAI's `mcpfs` (Apache-2.0) with a decoupled async [`VfsBackend`] trait,
//! `--omni-project` response projection, and `--semantic` search hook.

pub mod backend;
pub mod cache;
pub mod catalog_budget;
pub mod json;
pub mod search;
pub mod sha256;
pub mod tool;
pub mod tree;

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::backend::{CatalogSnapshot, ToolCallRequest, VfsBackend};
use crate::cache::{Cache, FetchTime};
use crate::json::JsonValue;
use crate::tree::{
    add_resource, add_skill_file, component, Entry, Kind, Node, Paths, Tree, FRONTMATTER, MIME,
    NAMESPACES,
};

pub use backend::{BoxFuture, ResourcePayload, SkillEntry};
pub use search::{run as search_script, run_with_semantic as search_script_with_semantic};
pub use tool::{input as tool_input, input_with_projection as tool_input_with_projection};
pub use tree::ROOT;

pub const MAX_TOOL_INPUT: usize = 8 * 1024 * 1024;
const MAX_OBSERVED_MIME_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FsError {
    NotFound,
    NotDirectory,
    IsDirectory,
    BadHandle,
    NoAttribute,
    NotTool,
    TooManyOpenFiles,
    SnapshotBudget,
    Io,
}

impl std::fmt::Display for FsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            Self::NotFound => "not found",
            Self::NotDirectory => "not a directory",
            Self::IsDirectory => "is a directory",
            Self::BadHandle => "bad file handle",
            Self::NoAttribute => "no such extended attribute",
            Self::NotTool => "not an executable tool",
            Self::TooManyOpenFiles => "too many open files",
            Self::SnapshotBudget => "open resource snapshot budget exceeded",
            Self::Io => "i/o error",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for FsError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileKind {
    Directory,
    File,
}

impl FileKind {
    fn of(node: &Node) -> Self {
        match node.entry.kind {
            Kind::Directory => Self::Directory,
            _ => Self::File,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Attr {
    pub ino: u64,
    pub size: u64,
    pub perm: u16,
    pub kind: FileKind,
    pub nlink: u32,
    pub timestamp: SystemTime,
    pub modified: SystemTime,
}

pub struct DirEntry {
    pub name: String,
    pub ino: u64,
    pub kind: FileKind,
    pub next_offset: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Opened {
    pub fh: u64,
    pub immutable: bool,
}

pub struct ReadBytes {
    file: Arc<OpenFile>,
    range: Range<usize>,
}

impl AsRef<[u8]> for ReadBytes {
    fn as_ref(&self) -> &[u8] {
        &self.file.bytes[self.range.clone()]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ToolStatus {
    Json,
    Error,
    Text,
}

#[derive(Clone, Debug)]
pub struct ToolOutput {
    /// Compact JSON, including the encoded string for verbatim text.
    pub bytes: Vec<u8>,
    pub status: ToolStatus,
}

struct OpenFile {
    ino: u64,
    bytes: Arc<[u8]>,
    modified: SystemTime,
    _handle: Option<OwnedSemaphorePermit>,
    _snapshot: Option<OwnedSemaphorePermit>,
}

/// Optional limits for adapters serving untrusted filesystem clients.
#[derive(Clone, Copy, Debug)]
pub struct OpenLimits {
    pub handles: usize,
    pub snapshot_bytes: usize,
}

struct OpenBudget {
    handles: Arc<Semaphore>,
    snapshots: Arc<Semaphore>,
}

struct ObservedResource {
    size: u64,
    mime: Option<String>,
    digest: [u8; 32],
    fetched: FetchTime,
    modified: SystemTime,
}

#[derive(Default)]
struct Handles {
    open: HashMap<u64, Arc<OpenFile>>,
    observed: HashMap<u64, ObservedResource>,
    observed_mime_bytes: usize,
}

impl Handles {
    fn observe(
        &mut self,
        ino: u64,
        mut resource: ObservedResource,
        limit_mime: bool,
    ) -> SystemTime {
        let previous = self.observed.get(&ino);
        if let Some(previous) = previous {
            let unchanged = previous.digest == resource.digest;
            if previous.fetched.started > resource.fetched.started {
                return if unchanged {
                    previous.modified
                } else {
                    resource.fetched.timestamp
                };
            }
            resource.modified = if unchanged {
                previous.modified
            } else {
                resource
                    .fetched
                    .timestamp
                    .max(previous.modified + Duration::from_nanos(1))
            };
        }
        self.observed_mime_bytes -= previous
            .and_then(|entry| entry.mime.as_ref())
            .map_or(0, String::capacity);
        if limit_mime
            && self.observed_mime_bytes + resource.mime.as_ref().map_or(0, String::capacity)
                > MAX_OBSERVED_MIME_BYTES
        {
            resource.mime = None;
        }
        self.observed_mime_bytes += resource.mime.as_ref().map_or(0, String::capacity);
        let modified = resource.modified;
        self.observed.insert(ino, resource);
        modified
    }
}

struct MountedBackend {
    backend: Arc<dyn VfsBackend>,
    cache: Cache,
}

/// A live MCP namespace with hot-reloadable lossless catalog tree, cached resource reads, and open handles.
pub struct Vfs {
    tree: RwLock<Arc<Tree>>,
    backends: Vec<MountedBackend>,
    helper: PathBuf,
    handles: Mutex<Handles>,
    open_budget: Option<OpenBudget>,
    next: AtomicU64,
    next_ino: AtomicU64,
    generation: AtomicU64,
    reload_lock: tokio::sync::Mutex<()>,
    mounted: SystemTime,
}

fn populate_paths(
    paths: &mut Paths,
    catalog: &CatalogSnapshot,
    helper: &Path,
) -> Result<(), String> {
    for tool in &catalog.tools {
        if let Some(name) = tool.get("name").and_then(|v| v.as_str()) {
            let entry = paths.tool_entry(name, tool, helper)?;
            paths.insert(vec!["tools".into(), component(name)], entry)?;
        }
    }
    for res in &catalog.resources {
        if let Some(uri) = res.get("uri").and_then(|v| v.as_str()) {
            let entry = Entry::resource(uri, res);
            add_resource(paths, uri, entry)?;
        }
    }
    for skill in &catalog.skills {
        let mut saw_entry = false;
        for res in &skill.resources {
            if let Some(uri) = res.get("uri").and_then(|v| v.as_str()) {
                let mut entry = Entry::resource(uri, res);
                if uri == skill.uri {
                    saw_entry = true;
                    if let Some(fm) = &skill.frontmatter {
                        entry.attrs.insert(FRONTMATTER, paths.json_bytes(fm)?);
                    }
                }
                add_skill_file(paths, uri, entry)?;
            }
        }
        if !saw_entry && !skill.uri.is_empty() {
            let mut desc = json!({
                "uri": skill.uri.clone(),
                "name": "SKILL.md",
                "mimeType": "text/markdown"
            });
            if let Some(fm) = &skill.frontmatter {
                if let Some(d) = fm.get("description").and_then(|v| v.as_str()) {
                    desc.insert("description", JsonValue::from(d));
                }
            }
            let mut entry = Entry::resource(&skill.uri, &desc);
            if let Some(fm) = &skill.frontmatter {
                entry.attrs.insert(FRONTMATTER, paths.json_bytes(fm)?);
            }
            add_skill_file(paths, &skill.uri, entry)?;
        }
    }
    Ok(())
}

impl Vfs {
    /// Discover catalogs from one or more [`VfsBackend`] instances, build the lossless tree,
    /// embed `helper` in generated tool/search scripts, and apply optional open-file limits.
    pub async fn mount(
        backends: Vec<Arc<dyn VfsBackend>>,
        helper: &Path,
        limits: Option<OpenLimits>,
    ) -> Result<Arc<Self>, String> {
        if backends.is_empty() {
            return Err("at least one VfsBackend is required".to_string());
        }
        let open_budget = if let Some(limits) = limits {
            if limits.handles > Semaphore::MAX_PER_PERMITS()
                || limits.snapshot_bytes > Semaphore::MAX_PER_PERMITS()
            {
                return Err("open limits exceed semaphore capacity".to_string());
            }
            Some(OpenBudget {
                handles: Arc::new(Semaphore::new(limits.handles)),
                snapshots: Arc::new(Semaphore::new(limits.snapshot_bytes)),
            })
        } else {
            None
        };

        let tree = Self::build_catalog_tree(&backends, helper).await?;
        let next_ino = tree.max_ino().saturating_add(1);

        let mounted_backends = backends
            .into_iter()
            .map(|backend| MountedBackend {
                backend,
                cache: Cache::default(),
            })
            .collect();

        Ok(Arc::new(Self {
            tree: RwLock::new(Arc::new(tree)),
            backends: mounted_backends,
            helper: helper.to_path_buf(),
            handles: Mutex::default(),
            open_budget,
            next: AtomicU64::new(1),
            next_ino: AtomicU64::new(next_ino),
            generation: AtomicU64::new(1),
            reload_lock: tokio::sync::Mutex::new(()),
            mounted: SystemTime::now(),
        }))
    }

    async fn build_catalog_tree(
        backends: &[Arc<dyn VfsBackend>],
        helper: &Path,
    ) -> Result<Tree, String> {
        let named = backends.len() > 1;
        let mut path_sets = Paths::for_mount(backends.len(), named)?;
        let mut built_trees = Vec::with_capacity(backends.len());

        for (backend, paths) in backends.iter().zip(path_sets.iter_mut()) {
            let catalog = backend
                .discover_catalog()
                .await
                .map_err(|e| format!("discovering catalog for '{}': {e}", backend.server_name()))?;
            populate_paths(paths, &catalog, helper)?;
        }

        for (backend, paths) in backends.iter().zip(path_sets) {
            let sub_tree = Tree::build(paths)?;
            built_trees.push((backend.server_name().to_string(), sub_tree));
        }

        let mut tree = if named {
            Tree::merge(built_trees)?
        } else {
            built_trees.into_iter().next().unwrap().1
        };
        tree.add_search(helper)?;
        Ok(tree)
    }

    fn tree_snapshot(&self) -> Arc<Tree> {
        self.tree.read().unwrap().clone()
    }

    /// Returns the monotonic catalog generation counter (starts at `1` on initial mount
    /// and increments by `1` on each successful [`Vfs::reload`]).
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Rediscovers catalogs from all mounted backends, remaps inodes against the current tree
    /// outside the write lock (preserving stable inodes for unchanged `(path, kind)` nodes),
    /// swaps the active tree atomically, clears resource caches, and increments `generation`.
    pub async fn reload(&self) -> Result<u64, String> {
        let _reload_guard = self.reload_lock.lock().await;
        let backends: Vec<Arc<dyn VfsBackend>> =
            self.backends.iter().map(|b| b.backend.clone()).collect();
        let mut new_tree = Self::build_catalog_tree(&backends, &self.helper).await?;
        let old_tree = self.tree_snapshot();
        new_tree.remap_inodes(&old_tree, &self.next_ino);
        let new_arc = Arc::new(new_tree);
        {
            let mut guard = self.tree.write().unwrap();
            *guard = new_arc.clone();
        }
        {
            let mut handles = self.handles.lock().unwrap();
            let mut removed_mime_bytes = 0usize;
            handles.observed.retain(|&ino, entry| {
                let keep = new_arc.node(ino).is_some();
                if !keep {
                    removed_mime_bytes = removed_mime_bytes
                        .saturating_add(entry.mime.as_ref().map_or(0, String::capacity));
                }
                keep
            });
            handles.observed_mime_bytes = handles
                .observed_mime_bytes
                .saturating_sub(removed_mime_bytes);
        }
        self.clear_all_caches();
        let new_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        Ok(new_gen)
    }

    pub fn node_count(&self) -> usize {
        self.tree_snapshot().node_count()
    }

    pub fn invalidate_uri(&self, uri: &str) {
        for b in &self.backends {
            b.cache.invalidate(uri);
        }
    }

    pub fn clear_all_caches(&self) {
        for b in &self.backends {
            b.cache.clear();
        }
    }

    pub fn resolve_path(&self, raw_path: &str) -> Result<u64, FsError> {
        let tree = self.tree_snapshot();
        let mut ino = ROOT;
        for part in raw_path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            let node = tree.node(ino).ok_or(FsError::NotFound)?;
            if FileKind::of(node) != FileKind::Directory {
                return Err(FsError::NotDirectory);
            }
            if part == ".." {
                ino = node.parent;
            } else {
                ino = node.child(part).ok_or(FsError::NotFound)?;
            }
        }
        Ok(ino)
    }

    pub fn lookup(&self, parent: u64, name: &OsStr) -> Result<Attr, FsError> {
        let tree = self.tree_snapshot();
        let dir = tree.node(parent).ok_or(FsError::NotFound)?;
        if FileKind::of(dir) != FileKind::Directory {
            return Err(FsError::NotDirectory);
        }
        let ino = match name.to_str() {
            Some(".") => parent,
            Some("..") => dir.parent,
            Some(name) => dir.child(name).ok_or(FsError::NotFound)?,
            None => return Err(FsError::NotFound),
        };
        self.attr_in_tree(&tree, ino, None)
    }

    pub fn attr(&self, ino: u64, fh: Option<u64>) -> Result<Attr, FsError> {
        let tree = self.tree_snapshot();
        self.attr_in_tree(&tree, ino, fh)
    }

    fn attr_in_tree(&self, tree: &Tree, ino: u64, fh: Option<u64>) -> Result<Attr, FsError> {
        let node = tree.node(ino).ok_or(FsError::NotFound)?;
        let (perm, size, modified) = match &node.entry.kind {
            Kind::Directory => (0o500, 0, self.mounted),
            Kind::Tool(tool) => (0o500, tool.script.len() as u64, self.mounted),
            Kind::Search(script) => (0o500, script.len() as u64, self.mounted),
            Kind::Resource(_) => {
                let handles = self.handles.lock().unwrap();
                let (size, modified) = fh
                    .and_then(|id| handles.open.get(&id))
                    .filter(|file| file.ino == ino)
                    .map(|file| (file.bytes.len() as u64, file.modified))
                    .or_else(|| {
                        handles
                            .observed
                            .get(&ino)
                            .map(|entry| (entry.size, entry.modified))
                    })
                    .unwrap_or((node.entry.size, self.mounted));
                (0o400, size, modified)
            }
        };
        Ok(Attr {
            ino,
            size,
            perm,
            kind: FileKind::of(node),
            nlink: node.nlink,
            timestamp: self.mounted,
            modified,
        })
    }

    pub fn readdir(
        &self,
        ino: u64,
        offset: usize,
    ) -> Result<impl Iterator<Item = DirEntry>, FsError> {
        let tree = self.tree_snapshot();
        let dir = tree.node(ino).ok_or(FsError::NotFound)?;
        if FileKind::of(dir) != FileKind::Directory {
            return Err(FsError::NotDirectory);
        }
        let entries: Vec<DirEntry> = [(".".to_string(), ino), ("..".to_string(), dir.parent)]
            .into_iter()
            .skip(offset)
            .chain(
                dir.children
                    .iter()
                    .skip(offset.saturating_sub(2))
                    .map(|(name, child)| (name.clone(), *child)),
            )
            .enumerate()
            .filter_map(|(index, (name, child_ino))| {
                let kind = FileKind::of(tree.node(child_ino)?);
                Some(DirEntry {
                    name,
                    ino: child_ino,
                    kind,
                    next_offset: offset + index + 1,
                })
            })
            .collect();
        Ok(entries.into_iter())
    }

    pub async fn open(&self, ino: u64) -> Result<Opened, FsError> {
        let tree = self.tree_snapshot();
        let node = tree.node(ino).ok_or(FsError::NotFound)?;
        if matches!(node.entry.kind, Kind::Directory) {
            return Err(FsError::IsDirectory);
        }
        let handle = self
            .open_budget
            .as_ref()
            .map(|budget| {
                budget
                    .handles
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| FsError::TooManyOpenFiles)
            })
            .transpose()?;
        let (bytes, metadata) = match &node.entry.kind {
            Kind::Directory => unreachable!(),
            Kind::Tool(tool) => (tool.script.clone(), None),
            Kind::Search(script) => (script.clone(), None),
            Kind::Resource(resource) => {
                let backend = &self.backends[node.server];
                let data = backend
                    .cache
                    .read(backend.backend.as_ref(), resource)
                    .await
                    .map_err(|_| FsError::Io)?;
                (data.bytes, Some((data.mime, data.digest, data.fetched)))
            }
        };
        let snapshot = self
            .open_budget
            .as_ref()
            .filter(|_| metadata.is_some() && !bytes.is_empty())
            .map(|budget| {
                let size = u32::try_from(bytes.len()).map_err(|_| FsError::SnapshotBudget)?;
                budget
                    .snapshots
                    .clone()
                    .try_acquire_many_owned(size)
                    .map_err(|_| FsError::SnapshotBudget)
            })
            .transpose()?;
        let fh = self.next.fetch_add(1, Ordering::Relaxed);
        let immutable = metadata.is_none();
        let mut handles = self.handles.lock().unwrap();
        let modified = if let Some((mime, digest, fetched)) = metadata {
            handles.observe(
                ino,
                ObservedResource {
                    size: bytes.len() as u64,
                    mime,
                    digest,
                    fetched,
                    modified: self.mounted,
                },
                self.open_budget.is_some(),
            )
        } else {
            self.mounted
        };
        handles.open.insert(
            fh,
            Arc::new(OpenFile {
                ino,
                bytes,
                modified,
                _handle: handle,
                _snapshot: snapshot,
            }),
        );
        Ok(Opened { fh, immutable })
    }

    pub fn read(&self, ino: u64, fh: u64, offset: u64, size: u32) -> Result<ReadBytes, FsError> {
        let file = self
            .handles
            .lock()
            .unwrap()
            .open
            .get(&fh)
            .filter(|file| file.ino == ino)
            .cloned()
            .ok_or(FsError::BadHandle)?;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(file.bytes.len());
        let end = start.saturating_add(size as usize).min(file.bytes.len());
        Ok(ReadBytes {
            file,
            range: start..end,
        })
    }

    pub fn release(&self, ino: u64, fh: u64) -> bool {
        let file = {
            let mut handles = self.handles.lock().unwrap();
            let matches_ino = handles
                .open
                .get(&fh)
                .map(|file| file.ino == ino)
                .unwrap_or(false);
            if !matches_ino {
                return false;
            }
            handles.open.remove(&fh)
        };
        file.is_some()
    }

    pub fn clear_handles(&self) {
        let open = std::mem::take(&mut self.handles.lock().unwrap().open);
        drop(open);
    }

    pub fn getxattr(&self, ino: u64, name: &OsStr) -> Result<Cow<'static, [u8]>, FsError> {
        let tree = self.tree_snapshot();
        let node = tree.node(ino).ok_or(FsError::NotFound)?;
        if name == MIME {
            if let Some(mime) = self
                .handles
                .lock()
                .unwrap()
                .observed
                .get(&ino)
                .and_then(|entry| entry.mime.clone())
            {
                return Ok(Cow::Owned(mime.into_bytes()));
            }
        }
        name.to_str()
            .and_then(|name| node.entry.attrs.get(name))
            .map(|bytes| Cow::Owned(bytes.clone()))
            .ok_or(FsError::NoAttribute)
    }

    pub fn listxattr(&self, ino: u64) -> Result<Vec<&'static str>, FsError> {
        let tree = self.tree_snapshot();
        let node = tree.node(ino).ok_or(FsError::NotFound)?;
        let mut names: Vec<_> = node.entry.attrs.keys().copied().collect();
        if !node.entry.attrs.contains_key(MIME) {
            let has_observed_mime = self
                .handles
                .lock()
                .unwrap()
                .observed
                .get(&ino)
                .map(|entry| entry.mime.is_some())
                .unwrap_or(false);
            if has_observed_mime {
                names.push(MIME);
            }
        }
        Ok(names)
    }

    pub fn validate_tool(&self, ino: u64, fh: u64) -> Result<(), FsError> {
        let tree = self.tree_snapshot();
        if !matches!(
            tree.node(ino).map(|node| &node.entry.kind),
            Some(Kind::Tool(_))
        ) {
            return Err(FsError::NotTool);
        }
        let handles = self.handles.lock().unwrap();
        let valid = handles
            .open
            .get(&fh)
            .map(|file| file.ino == ino)
            .unwrap_or(false);
        if !valid {
            return Err(FsError::BadHandle);
        }
        Ok(())
    }

    pub async fn invoke(
        &self,
        ino: u64,
        fh: u64,
        arguments: JsonValue,
    ) -> Result<ToolOutput, FsError> {
        self.invoke_with_options(ino, fh, arguments, None, None)
            .await
    }

    pub async fn invoke_with_options(
        &self,
        ino: u64,
        fh: u64,
        arguments: JsonValue,
        timeout: Option<Duration>,
        projection: Option<Vec<String>>,
    ) -> Result<ToolOutput, FsError> {
        let tree = self.tree_snapshot();
        let node = tree.node(ino).ok_or(FsError::NotTool)?;
        let tool = match &node.entry.kind {
            Kind::Tool(t) => t,
            _ => return Err(FsError::NotTool),
        };
        {
            let handles = self.handles.lock().unwrap();
            let valid = handles
                .open
                .get(&fh)
                .map(|file| file.ino == ino)
                .unwrap_or(false);
            if !valid {
                return Err(FsError::BadHandle);
            }
        }
        let backend = &self.backends[node.server];
        let req = ToolCallRequest {
            name: tool.name.clone(),
            arguments,
            timeout,
            projection,
        };
        let result = backend.backend.call_tool(req).await;
        backend.cache.clear();
        Ok(result.unwrap_or_else(|error| ToolOutput {
            bytes: json!({"error": {"message": error}})
                .to_string_compact()
                .into_bytes(),
            status: ToolStatus::Error,
        }))
    }

    /// Convenience helper for CLI (`omni fs cat`): reads all bytes of a virtual file by path.
    pub async fn read_path(&self, path: &str) -> Result<Vec<u8>, FsError> {
        let ino = self.resolve_path(path)?;
        let opened = self.open(ino).await?;
        let attr = self.attr(ino, Some(opened.fh))?;
        let total = usize::try_from(attr.size).unwrap_or(usize::MAX);
        let mut out = Vec::with_capacity(total.min(1024 * 1024));
        let mut offset = 0u64;
        loop {
            let chunk = self.read(ino, opened.fh, offset, 65536)?;
            if chunk.as_ref().is_empty() {
                break;
            }
            out.extend_from_slice(chunk.as_ref());
            offset += chunk.as_ref().len() as u64;
        }
        self.release(ino, opened.fh);
        Ok(out)
    }

    /// Convenience helper for CLI (`omni fs exec`): invokes a tool by virtual path.
    pub async fn exec_tool_path(
        &self,
        path: &str,
        arguments: JsonValue,
        timeout: Option<Duration>,
        projection: Option<Vec<String>>,
    ) -> Result<ToolOutput, FsError> {
        let ino = self.resolve_path(path)?;
        let opened = self.open(ino).await?;
        let result = self
            .invoke_with_options(ino, opened.fh, arguments, timeout, projection)
            .await;
        self.release(ino, opened.fh);
        result
    }

    /// Convenience helper for CLI (`omni fs search`): searches mounted namespaces.
    pub async fn search_paths(
        &self,
        query: &str,
        namespace_filter: Option<&str>,
        semantic: bool,
        limit: usize,
    ) -> Result<Vec<String>, String> {
        if semantic {
            let mut results = Vec::new();
            for b in &self.backends {
                let mut hits = b.backend.semantic_search(query, limit).await?;
                results.append(&mut hits);
            }
            if !results.is_empty() {
                if let Some(ns) = namespace_filter {
                    results.retain(|p| p.starts_with(&format!("{ns}/")));
                }
                results.truncate(limit);
                return Ok(results);
            }
        }
        let needle = query.to_lowercase();
        let mut matches = Vec::new();
        let tree = self.tree_snapshot();
        let root = tree.node(ROOT).ok_or_else(|| "missing root".to_string())?;
        for ns in NAMESPACES {
            if let Some(filter) = namespace_filter {
                if filter != ns {
                    continue;
                }
            }
            let Some(dir) = root.child(ns).and_then(|ino| tree.node(ino)) else {
                continue;
            };
            let mut stack = vec![(ns.to_string(), dir)];
            while let Some((prefix, node)) = stack.pop() {
                for (name, child_ino) in &node.children {
                    if let Some(child) = tree.node(*child_ino) {
                        let path = format!("{prefix}/{name}");
                        let mut hay = path.to_lowercase();
                        for attr_bytes in child.entry.attrs.values() {
                            if let Ok(s) = std::str::from_utf8(attr_bytes) {
                                hay.push(' ');
                                hay.push_str(&s.to_lowercase());
                            }
                        }
                        if !child.is_directory() && hay.contains(&needle) {
                            matches.push(path.clone());
                            if matches.len() >= limit {
                                return Ok(matches);
                            }
                        }
                        if child.is_directory() {
                            stack.push((path, child));
                        }
                    }
                }
            }
        }
        matches.sort();
        Ok(matches)
    }

    /// Renders the mounted VFS tree as a JSON structure (for `omni fs tree` and `GET /api/v1/vfs/tree`).
    pub fn tree_to_json(&self) -> JsonValue {
        let tree = self.tree_snapshot();
        Self::node_to_json(&tree, ROOT, "/")
    }

    fn node_to_json(tree: &Tree, ino: u64, name: &str) -> JsonValue {
        let Some(node) = tree.node(ino) else {
            return JsonValue::Null;
        };
        let kind = match &node.entry.kind {
            Kind::Directory => "directory",
            Kind::Tool(_) => "tool",
            Kind::Resource(_) => "resource",
            Kind::Search(_) => "search",
        };
        let mut obj = json!({
            "name": name,
            "ino": ino as i64,
            "kind": kind
        });
        if let Some(uri) = node
            .entry
            .attrs
            .get(tree::URI)
            .and_then(|b| std::str::from_utf8(b).ok())
        {
            obj.insert("uri", JsonValue::from(uri));
        }
        if let Some(mime) = node
            .entry
            .attrs
            .get(tree::MIME)
            .and_then(|b| std::str::from_utf8(b).ok())
        {
            obj.insert("mimeType", JsonValue::from(mime));
        }
        if !node.children.is_empty() {
            let children: Vec<JsonValue> = node
                .children
                .iter()
                .map(|(child_name, child_ino)| Self::node_to_json(tree, *child_ino, child_name))
                .collect();
            obj.insert("children", JsonValue::Array(children));
        }
        obj
    }
}

trait SemaphoreExt {
    #[allow(non_snake_case)]
    fn MAX_PER_PERMITS() -> usize;
}

impl SemaphoreExt for Semaphore {
    fn MAX_PER_PERMITS() -> usize {
        Semaphore::MAX_PERMITS
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Instant, UNIX_EPOCH};

    use super::*;

    #[test]
    fn older_fetch_cannot_rollback_resource_attributes() {
        let started = Instant::now();
        let resource = |ordinal: u8| {
            let age = Duration::from_secs(u64::from(ordinal));
            ObservedResource {
                size: u64::from(ordinal),
                mime: None,
                digest: [ordinal; 32],
                fetched: FetchTime {
                    started: started + age,
                    timestamp: UNIX_EPOCH + age,
                },
                modified: UNIX_EPOCH,
            }
        };
        let mut handles = Handles::default();
        let ino = ROOT + 1;
        handles.observe(ino, resource(0), false);
        let latest = handles.observe(ino, resource(2), false);
        let detached = handles.observe(ino, resource(1), false);
        assert!(detached < latest);
        assert_eq!(handles.observed[&ino].modified, latest);
        assert_eq!(handles.observed[&ino].size, 2);
    }
}
