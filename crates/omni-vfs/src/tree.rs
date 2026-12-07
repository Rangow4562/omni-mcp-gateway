use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::mem::size_of;
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::catalog_budget::CatalogBudget;
use crate::json::JsonValue;
use crate::sha256::{hex_lower, sha256_hex, Sha256};

pub const ROOT: u64 = 1;
pub const MIME: &str = "user.mcp.mime_type";
pub const URI: &str = "user.mcp.uri";
pub const NAME: &str = "user.mcp.name";
pub const DESCRIPTION: &str = "user.mcp.description";
pub const FRONTMATTER: &str = "user.mcp.frontmatter";
pub const NAMESPACES: [&str; 3] = ["tools", "resources", "skills"];

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Resource {
    pub uri: String,
    pub digest: Option<String>,
    pub expected_size: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct Tool {
    pub name: String,
    pub script: Arc<[u8]>,
}

/// One advertised file or directory, with its original MCP identity.
#[derive(Clone, Debug, Default)]
pub enum Kind {
    #[default]
    Directory,
    Resource(Resource),
    Tool(Tool),
    Search(Arc<[u8]>),
}

#[derive(Clone, Debug, Default)]
pub struct Entry {
    pub kind: Kind,
    pub attrs: BTreeMap<&'static str, Vec<u8>>,
    pub size: u64,
}

impl Entry {
    /// Build a resource inode from its advertised identity and metadata.
    pub fn resource(uri: &str, desc: &JsonValue) -> Self {
        let size = desc["size"].as_u64();
        let mime = desc["mimeType"].as_str();
        let digest = desc["digest"].as_str().map(String::from);
        let kind = if mime == Some("inode/directory") {
            Kind::Directory
        } else {
            Kind::Resource(Resource {
                uri: uri.into(),
                digest,
                expected_size: size,
            })
        };
        let mut attrs = BTreeMap::from([(URI, uri.as_bytes().to_vec())]);
        for (field, attr) in [("name", NAME), ("description", DESCRIPTION)] {
            if let Some(text) = desc[field].as_str() {
                attrs.insert(attr, text.as_bytes().to_vec());
            }
        }
        if let Some(mime) = mime {
            attrs.insert(MIME, mime.as_bytes().to_vec());
        }
        Self {
            kind,
            attrs,
            size: size.unwrap_or(0),
        }
    }

    fn payload_bytes(&self) -> usize {
        let identity = match &self.kind {
            Kind::Directory => 0,
            Kind::Resource(resource) => {
                resource.uri.capacity() + resource.digest.as_ref().map_or(0, String::capacity)
            }
            Kind::Tool(tool) => tool.name.capacity() + tool.script.len(),
            Kind::Search(bytes) => bytes.len(),
        };
        identity
            + self
                .attrs
                .values()
                .map(|v| size_of::<(&str, Vec<u8>)>() + v.capacity())
                .sum::<usize>()
    }
}

fn bounded(s: String) -> String {
    if s.len() <= 255 {
        s
    } else {
        format!("~sha256-{}", sha256_hex(s.as_bytes()))
    }
}

/// Encode a remote name as one POSIX path component. Tilde is reserved for driver markers.
pub fn component(s: &str) -> String {
    if s.is_empty() {
        return "~empty".into();
    }
    let mut out = String::new();
    if s.len() <= 255 {
        encode_bytes(s.as_bytes(), s != "." && s != "..", &mut out);
        return bounded(out);
    }
    let mut hash = Sha256::new();
    for chunk in s.as_bytes().chunks(256) {
        out.clear();
        encode_bytes(chunk, true, &mut out);
        hash.update(out.as_bytes());
    }
    format!("~sha256-{}", hex_lower(&hash.finalize()))
}

fn encode_bytes(bytes: &[u8], allow_dot: bool, out: &mut String) {
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-') || (b == b'.' && allow_dot) {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}

/// Preserve URI spelling, authority, empty segments, query and fragment without URL normalization.
pub fn uri_path(uri: &str) -> Vec<String> {
    let (scheme, rest) = match uri.split_once(':') {
        Some(pair) => pair,
        None => return vec!["~raw".into(), component(uri)],
    };
    let mut path = vec![component(scheme)];
    let rest = match rest.strip_prefix("//") {
        Some(s) => s,
        None => {
            path.push("~opaque".into());
            rest
        }
    };
    let (base, suffix) = rest.split_at(rest.find(['?', '#']).unwrap_or(rest.len()));
    let mut length = path.iter().map(|part| part.len() + 1).sum::<usize>();
    let mut segments = base.split('/').peekable();
    while let Some(segment) = segments.next() {
        let mut part = component(segment);
        if segments.peek().is_none() && !suffix.is_empty() {
            part = bounded(format!("{part}~suffix{}", component(suffix)));
        }
        length += part.len() + 1;
        if length > 3000 {
            path.truncate(1);
            path.push(format!("~uri-{}", sha256_hex(uri.as_bytes())));
            break;
        }
        path.push(part);
    }
    path
}

pub const MAX_PROJECTED_NODES: usize = 262_144;

pub struct Paths {
    paths: BTreeMap<Vec<String>, usize>,
    entries: Vec<Entry>,
    pub bytes: CatalogBudget,
    remaining: Arc<Mutex<usize>>,
    projections: usize,
}

impl Paths {
    pub fn for_mount(servers: usize, named: bool) -> Result<Vec<Self>, String> {
        Self::with_limit(servers, named, MAX_PROJECTED_NODES)
    }

    pub fn with_limit(servers: usize, named: bool, limit: usize) -> Result<Vec<Self>, String> {
        let remaining = limit
            .checked_sub(servers)
            .and_then(|n| n.checked_sub(1 + usize::from(named)))
            .ok_or_else(|| "catalog exceeds projected node limit".to_string())?;
        let remaining = Arc::new(Mutex::new(remaining));
        let bytes = CatalogBudget::default();
        Ok((0..servers)
            .map(|_| Self {
                paths: BTreeMap::new(),
                entries: Vec::new(),
                bytes: bytes.clone(),
                remaining: remaining.clone(),
                projections: if named { 2 } else { 1 },
            })
            .collect())
    }

    pub fn json_bytes(&self, value: &JsonValue) -> Result<Vec<u8>, String> {
        let encoded = value.to_string_compact();
        self.bytes.charge(encoded.len())?;
        Ok(encoded.into_bytes())
    }

    /// Build an executable inode and expose the tool's wire schemas verbatim as JSON.
    pub fn tool_entry(
        &self,
        name: &str,
        desc: &JsonValue,
        executable: &Path,
    ) -> Result<Entry, String> {
        let available = self
            .bytes
            .remaining()
            .saturating_sub(include_bytes!("tool.sh").len());
        let exe_bytes = executable.to_string_lossy().into_owned().into_bytes();
        crate::tool::quoted_len(&exe_bytes, available)
            .ok_or_else(|| "catalog exceeds mount byte limit".to_string())?;
        let mut attrs = BTreeMap::from([
            (NAME, name.as_bytes().to_vec()),
            (MIME, b"text/x-shellscript".to_vec()),
            (
                "user.mcp.input_schema",
                self.json_bytes(&desc["inputSchema"])?,
            ),
        ]);
        if let Some(schema) = desc.get("outputSchema") {
            if !schema.is_null() {
                attrs.insert("user.mcp.output_schema", self.json_bytes(schema)?);
            }
        }
        if let Some(text) = desc["description"].as_str() {
            attrs.insert(DESCRIPTION, text.as_bytes().to_vec());
        }
        Ok(Entry {
            kind: Kind::Tool(Tool {
                name: name.into(),
                script: crate::tool::script(executable, name, desc).into(),
            }),
            attrs,
            size: 0,
        })
    }

    pub fn get(&self, path: &[String]) -> Option<&Entry> {
        self.paths.get(path).map(|&id| &self.entries[id])
    }

    pub fn insert(&mut self, path: Vec<String>, entry: Entry) -> Result<(), String> {
        self.store(path, entry)?;
        Ok(())
    }

    fn store(&mut self, path: Vec<String>, entry: Entry) -> Result<usize, String> {
        self.bytes
            .charge(size_of::<Entry>() + entry.payload_bytes())?;
        let id = self.path_id(path, self.entries.len())?;
        if id == self.entries.len() {
            self.entries.push(entry);
        } else {
            self.entries[id] = entry;
        }
        Ok(id)
    }

    fn path_id(&mut self, path: Vec<String>, new_id: usize) -> Result<usize, String> {
        let path_bytes = path.capacity() * size_of::<String>()
            + path.iter().map(String::capacity).sum::<usize>();
        self.bytes.charge(path_bytes + size_of::<usize>())?;
        match self.paths.entry(path) {
            std::collections::btree_map::Entry::Occupied(slot) => Ok(*slot.get()),
            std::collections::btree_map::Entry::Vacant(slot) => {
                let cost = (slot.key().len() + 1) * self.projections;
                let mut remaining = self.remaining.lock().unwrap();
                *remaining = remaining
                    .checked_sub(cost)
                    .ok_or_else(|| "catalog exceeds projected node limit".to_string())?;
                slot.insert(new_id);
                Ok(new_id)
            }
        }
    }
}

/// Add a resource to its ordinary namespace and mirror skill:// files under skills/.
pub fn add_resource(paths: &mut Paths, uri: &str, entry: Entry) -> Result<(), String> {
    insert_resource(paths, uri, entry, uri.starts_with("skill://"))
}

/// Project extension-declared skills using native URI schemes without colliding with skill:// names.
pub fn add_skill_file(paths: &mut Paths, uri: &str, entry: Entry) -> Result<(), String> {
    insert_resource(paths, uri, entry, true)
}

fn insert_resource(
    paths: &mut Paths,
    uri: &str,
    entry: Entry,
    show_skill: bool,
) -> Result<(), String> {
    let parts = uri_path(uri);
    let skill_path = show_skill.then(|| {
        let mut path = vec!["skills".into()];
        if uri.starts_with("skill://") {
            path.extend_from_slice(&parts[1..]);
        } else {
            path.push("~scheme".into());
            path.extend_from_slice(&parts);
        }
        path
    });
    let mut path = vec!["resources".into()];
    path.extend(parts);
    let id = paths.store(path, entry)?;
    if let Some(alias) = skill_path {
        if paths.path_id(alias, id)? != id {
            return Err("conflicting skill path".to_string());
        }
    }
    Ok(())
}

pub struct Node {
    pub parent: u64,
    pub nlink: u32,
    pub server: usize,
    pub entry: Entry,
    pub children: Vec<(String, u64)>,
}

impl Node {
    pub fn child(&self, name: &str) -> Option<u64> {
        let index = self
            .children
            .binary_search_by(|(key, _)| key.as_str().cmp(name))
            .ok()?;
        Some(self.children[index].1)
    }

    pub fn is_directory(&self) -> bool {
        matches!(self.entry.kind, Kind::Directory)
    }

    fn sort_children(&mut self) {
        self.children
            .sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
    }
}

pub struct Tree {
    nodes: Vec<Node>,
    bytes: CatalogBudget,
}

impl Tree {
    /// Assign stable inode numbers for a mounted catalog, relocating prefix files to ~value.
    pub fn build(paths: Paths) -> Result<Self, String> {
        let mut tree = Self::empty(paths.bytes)?;
        let mut entries = paths.entries;
        tree.bytes.charge(entries.len() * size_of::<u64>())?;
        let mut inodes = vec![0; entries.len()];
        let mut paths = paths.paths.into_iter().peekable();
        let mut parents: Vec<(String, u64)> = Vec::new();
        while let Some((mut path, id)) = paths.next() {
            if path.is_empty() {
                return Err("empty catalog path".to_string());
            }
            let directory = if let Some(origin) = tree.node(inodes[id]) {
                origin.is_directory()
            } else {
                matches!(entries[id].kind, Kind::Directory)
            };
            let is_prefix = paths
                .peek()
                .map(|(next, _)| next.starts_with(&path))
                .unwrap_or(false);
            if !directory && is_prefix {
                path.push("~value".into());
            }
            let name = path.pop().ok_or_else(|| "empty catalog path".to_string())?;
            let shared = parents
                .iter()
                .zip(&path)
                .take_while(|((previous, _), part)| previous == *part)
                .count();
            parents.truncate(shared);
            let mut parent = parents.last().map_or(ROOT, |(_, ino)| *ino);
            for part in path.into_iter().skip(shared) {
                parent = tree.add_node(parent, part.clone(), Entry::default())?;
                parents.push((part, parent));
            }
            let directory_name = directory.then(|| name.clone());
            let ino = if inodes[id] == 0 {
                let ino = tree.add_node(parent, name, std::mem::take(&mut entries[id]))?;
                inodes[id] = ino;
                ino
            } else {
                tree.link_entry(parent, name, inodes[id])?
            };
            if let Some(name) = directory_name {
                parents.push((name, ino));
            }
        }
        for node in &mut tree.nodes {
            node.sort_children();
        }
        Ok(tree)
    }

    /// Import server trees, then hard-link their files into the merged namespaces.
    pub fn merge(servers: Vec<(String, Tree)>) -> Result<Self, String> {
        let bytes = servers
            .first()
            .ok_or_else(|| "missing server tree".to_string())?
            .1
            .bytes
            .clone();
        let mut tree = Self::empty(bytes)?;
        let mut labels = Vec::with_capacity(servers.len());
        let mut roots = Vec::with_capacity(servers.len());
        let mut names = BTreeSet::new();
        for (server, (name, source)) in servers.into_iter().enumerate() {
            if name.is_empty() {
                return Err("server name cannot be empty".to_string());
            }
            let label = component(&name);
            let directory = if NAMESPACES.contains(&name.as_str()) || name == "search" {
                format!("~server-{name}")
            } else {
                label.clone()
            };
            if !names.insert(directory.clone()) {
                return Err(format!("duplicate server name: {name}"));
            }
            let offset = tree.nodes.len() as u64;
            let root = offset + ROOT;
            tree.link(ROOT, directory, root)?;
            tree.nodes[0].nlink += 1;
            labels.push(label);
            roots.push(root);
            tree.nodes.extend(
                source
                    .nodes
                    .into_iter()
                    .enumerate()
                    .map(|(index, mut node)| {
                        node.server = server;
                        node.parent = if index == 0 {
                            ROOT
                        } else {
                            node.parent + offset
                        };
                        for (_, child) in &mut node.children {
                            *child += offset;
                        }
                        node
                    }),
            );
        }
        for namespace in NAMESPACES {
            let origins: Vec<_> = roots
                .iter()
                .filter_map(|&root| tree.node(root)?.child(namespace))
                .collect();
            if origins.is_empty() {
                continue;
            }
            let root = tree.add_node(ROOT, namespace.into(), Entry::default())?;
            let mut pending = vec![(root, origins)];
            while let Some((parent, origins)) = pending.pop() {
                if let [origin] = origins.as_slice() {
                    let origin = (origin - ROOT) as usize;
                    for index in 0..tree.nodes[origin].children.len() {
                        let (name, ino) = tree.nodes[origin].children[index].clone();
                        tree.add_alias(parent, name, &[ino], &mut pending)?;
                    }
                    continue;
                }
                let mut children = BTreeMap::<String, Vec<u64>>::new();
                for origin in origins {
                    for (name, ino) in &tree.nodes[(origin - ROOT) as usize].children {
                        children.entry(name.clone()).or_default().push(*ino);
                    }
                }
                for (name, origins) in children {
                    let conflict = origins.len() > 1
                        && origins.iter().any(|&ino| {
                            let node = &tree.nodes[(ino - ROOT) as usize];
                            !node.is_directory()
                                || node.entry.attrs.contains_key(URI)
                                || (namespace == "skills" && node.child("SKILL.md").is_some())
                        });
                    if conflict {
                        for ino in origins {
                            let label = &labels[tree.nodes[(ino - ROOT) as usize].server];
                            let name = bounded(format!("{label}:{name}"));
                            tree.add_alias(parent, name, &[ino], &mut pending)?;
                        }
                    } else {
                        tree.add_alias(parent, name, &origins, &mut pending)?;
                    }
                }
                tree.nodes[(parent - ROOT) as usize].sort_children();
            }
        }
        tree.nodes[0].sort_children();
        Ok(tree)
    }

    fn empty(bytes: CatalogBudget) -> Result<Self, String> {
        bytes.charge(size_of::<Node>())?;
        Ok(Self {
            nodes: vec![Node {
                parent: ROOT,
                nlink: 2,
                server: 0,
                entry: Entry::default(),
                children: Vec::new(),
            }],
            bytes,
        })
    }

    fn add_node(&mut self, parent: u64, name: String, entry: Entry) -> Result<u64, String> {
        let ino = self.nodes.len() as u64 + ROOT;
        self.bytes.charge(size_of::<Node>())?;
        self.link(parent, name, ino)?;
        let parent_node = &mut self.nodes[(parent - ROOT) as usize];
        let nlink = if matches!(entry.kind, Kind::Directory) {
            parent_node.nlink += 1;
            2
        } else {
            1
        };
        self.nodes.push(Node {
            parent,
            nlink,
            server: 0,
            entry,
            children: Vec::new(),
        });
        Ok(ino)
    }

    fn link(&mut self, parent: u64, name: String, ino: u64) -> Result<(), String> {
        self.bytes
            .charge(size_of::<(String, u64)>() + name.capacity())?;
        self.nodes[(parent - ROOT) as usize]
            .children
            .push((name, ino));
        Ok(())
    }

    fn add_alias(
        &mut self,
        parent: u64,
        name: String,
        origins: &[u64],
        pending: &mut Vec<(u64, Vec<u64>)>,
    ) -> Result<(), String> {
        let child = match origins {
            [one] => self.link_entry(parent, name, *one)?,
            _ => self.add_node(parent, name, Entry::default())?,
        };
        if self.nodes[(child - ROOT) as usize].is_directory() {
            pending.push((child, origins.to_vec()));
        }
        Ok(())
    }

    fn link_entry(&mut self, parent: u64, name: String, ino: u64) -> Result<u64, String> {
        let origin = &self.nodes[(ino - ROOT) as usize];
        if origin.is_directory() {
            self.bytes.charge(origin.entry.payload_bytes())?;
            self.add_node(parent, name, origin.entry.clone())
        } else {
            self.link(parent, name, ino)?;
            self.nodes[(ino - ROOT) as usize].nlink += 1;
            Ok(ino)
        }
    }

    pub fn node(&self, ino: u64) -> Option<&Node> {
        self.nodes.get(usize::try_from(ino.checked_sub(1)?).ok()?)
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn add_search(&mut self, executable: &Path) -> Result<(), String> {
        let script = crate::search::script(executable, self, &self.bytes)?;
        self.bytes.charge(b"text/x-shellscript".len())?;
        self.add_node(
            ROOT,
            "search".into(),
            Entry {
                kind: Kind::Search(script.into()),
                attrs: BTreeMap::from([(MIME, b"text/x-shellscript".to_vec())]),
                size: 0,
            },
        )?;
        self.nodes[0].sort_children();
        Ok(())
    }
}
