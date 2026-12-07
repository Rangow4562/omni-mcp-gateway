use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::Path;

use crate::catalog_budget::CatalogBudget;
use crate::json::JsonValue;
use crate::tree::{Entry, Tree, DESCRIPTION, FRONTMATTER, NAME, NAMESPACES, ROOT, URI};

const USAGE: &str = "Usage: search [--tools] [--resources] [--skills] [--semantic] [--] QUERY\n\
Search names and descriptions for a case-insensitive literal substring (or semantic ranking with --semantic).\n\
Print matching paths relative to the mount root.";

const ROW: &str = "#[";

fn attr<'a>(entry: &'a Entry, name: &str) -> Option<&'a str> {
    std::str::from_utf8(entry.attrs.get(name)?).ok()
}

fn write_row(
    script: &mut dyn Write,
    path: &str,
    namespace: &str,
    entry: &Entry,
    budget: &CatalogBudget,
) -> Result<(), String> {
    let uri = attr(entry, URI);
    let mut name = attr(entry, NAME);
    let mut description = attr(entry, DESCRIPTION);
    let mut displayed = path.rsplit('/').next().unwrap_or(path);
    let frontmatter;
    match namespace {
        "tools" if name.is_none() => return Ok(()),
        "resources" => {
            let Some(uri) = uri else {
                return Ok(());
            };
            name = name.or(Some(uri));
        }
        "skills" => {
            let Some(skill_root) = uri.and_then(|uri| uri.strip_suffix("/SKILL.md")) else {
                return Ok(());
            };
            frontmatter = entry
                .attrs
                .get(FRONTMATTER)
                .map(|json| JsonValue::parse_slice(json))
                .transpose()?;
            let skill = frontmatter.as_ref().unwrap_or(&JsonValue::Null);
            name = skill["name"]
                .as_str()
                .or_else(|| skill_root.rsplit('/').next());
            description = skill["description"].as_str().or(description);
            if let Some((parent, _)) = path.rsplit_once('/') {
                displayed = parent.rsplit('/').next().unwrap_or(parent);
            }
        }
        _ => {}
    }
    let extra = [name.filter(|name| *name != displayed), description];
    let source_bytes = displayed.len() + extra.iter().flatten().map(|v| v.len()).sum::<usize>();
    if source_bytes > budget.remaining() {
        return Err("catalog exceeds mount byte limit".to_string());
    }
    let mut searchable = displayed.to_lowercase();
    for value in extra.into_iter().flatten() {
        searchable.push('\0');
        searchable.push_str(&value.to_lowercase());
    }
    let row = JsonValue::Array(vec![JsonValue::from(path), JsonValue::from(searchable)]);
    script.write_all(b"#").map_err(|e| e.to_string())?;
    script
        .write_all(row.to_string_compact().as_bytes())
        .map_err(|e| e.to_string())?;
    script.write_all(b"\n").map_err(|e| e.to_string())?;
    Ok(())
}

/// Generate one executable with a catalog snapshot in shell comments after exec.
pub(crate) fn script(
    executable: &Path,
    tree: &Tree,
    budget: &CatalogBudget,
) -> Result<Vec<u8>, String> {
    let exe_bytes = executable.to_string_lossy().into_owned().into_bytes();
    crate::tool::quoted_len(&exe_bytes, budget.remaining())
        .ok_or_else(|| "catalog exceeds mount byte limit".to_string())?;
    let mut header =
        b"#!/bin/bash\n# Search mounted MCP names and descriptions. Run with --help for usage.\nexec "
            .to_vec();
    crate::tool::shell_word(&mut header, &exe_bytes);
    if crate::tool::needs_vfs_helper_subcommand(executable) {
        header.extend_from_slice(b" __vfs-helper search \"$0\" \"$@\"\n\n# Catalog snapshot\n");
    } else {
        header.extend_from_slice(b" search \"$0\" \"$@\"\n\n# Catalog snapshot\n");
    }
    budget.write_bytes(|out| {
        out.write_all(&header).map_err(|e| e.to_string())?;
        let root = tree
            .node(ROOT)
            .ok_or_else(|| "missing mount root".to_string())?;
        for namespace in NAMESPACES {
            let Some(dir) = root.child(namespace).and_then(|ino| tree.node(ino)) else {
                continue;
            };
            let mut path = namespace.to_owned();
            let mut stack = vec![(path.len(), dir.children.iter())];
            while let Some((prefix, children)) = stack.last_mut() {
                let Some((name, ino)) = children.next() else {
                    stack.pop();
                    continue;
                };
                let node = tree
                    .node(*ino)
                    .ok_or_else(|| "missing catalog node".to_string())?;
                path.truncate(*prefix);
                path.push('/');
                path.push_str(name);
                write_row(out, &path, namespace, &node.entry, budget)?;
                if !node.children.is_empty() {
                    stack.push((path.len(), node.children.iter()));
                }
            }
        }
        Ok(())
    })
}

/// Parsed search query flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchQuery {
    pub scopes: [bool; NAMESPACES.len()],
    pub semantic: bool,
    pub query: String,
}

/// Parse CLI arguments for the mounted `search` script. Returns `Ok(None)` when `--help` was printed.
pub fn parse_args(args: &[OsString]) -> Result<Option<SearchQuery>, String> {
    let mut scopes = [false; NAMESPACES.len()];
    let mut semantic = false;
    let mut query = None;
    let mut options = true;
    for arg in args {
        let arg = arg
            .to_str()
            .ok_or_else(|| "search arguments must be UTF-8".to_string())?;
        if options {
            match arg {
                "-h" | "--help" => {
                    println!("{USAGE}");
                    return Ok(None);
                }
                "--semantic" => {
                    semantic = true;
                    continue;
                }
                "--" => {
                    options = false;
                    continue;
                }
                _ => {}
            }
            if let Some(flag) = arg.strip_prefix("--") {
                if let Some(scope) = NAMESPACES.iter().position(|name| *name == flag) {
                    scopes[scope] = true;
                    continue;
                }
            }
            if arg.starts_with('-') {
                return Err(format!("unknown search option {arg}\n{USAGE}"));
            }
        }
        if query.replace(arg).is_some() {
            return Err(USAGE.to_string());
        }
    }
    let query = query
        .filter(|q| !q.is_empty())
        .ok_or_else(|| USAGE.to_string())?
        .to_lowercase();
    if !scopes.contains(&true) {
        scopes.fill(true);
    }
    Ok(Some(SearchQuery {
        scopes,
        semantic,
        query,
    }))
}

pub fn run(script: &Path, args: &[OsString]) -> Result<bool, String> {
    run_with_semantic(script, args, None)
}

type SemanticHook<'a> = &'a dyn Fn(&str) -> Result<Vec<String>, String>;

/// Execute search against a mounted `search` script with an optional `--semantic` hook.
pub fn run_with_semantic(
    script: &Path,
    args: &[OsString],
    semantic_hook: Option<SemanticHook<'_>>,
) -> Result<bool, String> {
    let parsed = match parse_args(args)? {
        Some(q) => q,
        None => return Ok(true),
    };
    let mut out = BufWriter::new(io::stdout().lock());
    if parsed.semantic {
        if let Some(hook) = semantic_hook {
            let matches = hook(&parsed.query)?;
            for path in matches {
                let namespace = path.split('/').next().unwrap_or_default();
                if NAMESPACES
                    .iter()
                    .zip(parsed.scopes)
                    .any(|(name, enabled)| *name == namespace && enabled)
                {
                    writeln!(out, "{path}").map_err(|e| e.to_string())?;
                }
            }
            out.flush().map_err(|e| e.to_string())?;
            return Ok(true);
        }
    }
    let file = File::open(script).map_err(|e| format!("opening mounted search script: {e}"))?;
    let mut catalog = BufReader::new(file);
    let mut line = String::new();
    while catalog.read_line(&mut line).map_err(|e| e.to_string())? != 0 {
        if line.starts_with(ROW) {
            let val = JsonValue::parse(&line[1..])
                .map_err(|e| format!("invalid mounted search catalog: {e}"))?;
            if let Some(arr) = val.as_array() {
                if arr.len() == 2 {
                    let path = arr[0].as_str().unwrap_or_default();
                    let searchable = arr[1].as_str().unwrap_or_default();
                    let namespace = path.split('/').next().unwrap_or_default();
                    if NAMESPACES
                        .iter()
                        .zip(parsed.scopes)
                        .any(|(name, enabled)| *name == namespace && enabled)
                        && searchable.contains(&parsed.query)
                    {
                        writeln!(out, "{path}").map_err(|e| e.to_string())?;
                    }
                }
            }
        }
        line.clear();
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(true)
}
