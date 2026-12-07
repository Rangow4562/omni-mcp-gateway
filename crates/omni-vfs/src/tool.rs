mod help;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::Path;

use crate::json::JsonValue;
use crate::MAX_TOOL_INPUT;

/// Parsed CLI tool arguments with optional OmniMCP `--omni-project` response projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedToolInput {
    pub arguments: Vec<u8>,
    pub projection: Option<Vec<String>>,
}

pub(crate) fn shell_word(script: &mut Vec<u8>, bytes: &[u8]) {
    script.push(b'\'');
    for &byte in bytes {
        if byte == b'\'' {
            script.extend_from_slice(b"'\\''");
        } else {
            script.push(byte);
        }
    }
    script.push(b'\'');
}

const HELP_LIMIT: usize = 64 * 1024;
const OPTION_LIMIT: usize = 64 * 1024;

pub(crate) fn quoted_len(bytes: &[u8], limit: usize) -> Option<usize> {
    if bytes.len() > limit {
        return None;
    }
    let size = 2 + bytes.len() + 3 * bytes.iter().filter(|&&b| b == b'\'').count();
    (size <= limit).then_some(size)
}

fn option_table(fields: &BTreeMap<&str, String>, fallback: &str, limit: usize) -> Option<Vec<u8>> {
    let mut table = Vec::new();
    for (&key, hint) in fields {
        if !is_option_name(key) || hint == fallback {
            continue;
        }
        let remaining = limit - table.len();
        let size = quoted_len(key.as_bytes(), remaining)?
            + b") value_type=".len()
            + quoted_len(hint.as_bytes(), remaining)?
            + b" ;;\n".len();
        if size > remaining {
            return None;
        }
        shell_word(&mut table, key.as_bytes());
        table.extend_from_slice(b") value_type=");
        shell_word(&mut table, hint.as_bytes());
        table.extend_from_slice(b" ;;\n");
    }
    let remaining = limit - table.len();
    if b"*) value_type=".len() + quoted_len(fallback.as_bytes(), remaining)? + b" ;;\n".len()
        > remaining
    {
        return None;
    }
    table.extend_from_slice(b"*) value_type=");
    shell_word(&mut table, fallback.as_bytes());
    table.extend_from_slice(b" ;;\n");
    Some(table)
}

pub(crate) fn script(executable: &Path, name: &str, desc: &JsonValue) -> Vec<u8> {
    script_with_limits(executable, name, desc, HELP_LIMIT, OPTION_LIMIT)
}

pub(crate) fn needs_vfs_helper_subcommand(executable: &Path) -> bool {
    let stem = executable
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    !matches!(stem, "omni-fs-helper" | "mcpfs-helper")
}

fn script_with_limits(
    executable: &Path,
    name: &str,
    desc: &JsonValue,
    help_limit: usize,
    option_limit: usize,
) -> Vec<u8> {
    let input = &desc["inputSchema"];
    let default_empty = help::defaults_to_empty_object(input);
    let options = help::option_types(input, option_limit);
    let table = options
        .as_ref()
        .and_then(|options| option_table(&options.fields, &options.fallback, option_limit));
    let mut out = b"#!/bin/bash\n".to_vec();
    help::write_header(
        &mut out,
        name,
        desc,
        default_empty,
        options.as_ref().filter(|_| table.is_some()),
        help_limit,
    );
    out.extend_from_slice(b"\n# --- Executable logic ---\ndriver=");
    let exe_bytes = executable.to_string_lossy().into_owned().into_bytes();
    shell_word(&mut out, &exe_bytes);
    if needs_vfs_helper_subcommand(executable) {
        out.extend_from_slice(b"\nhelper_prefix='__vfs-helper'");
    } else {
        out.extend_from_slice(b"\nhelper_prefix=''");
    }
    out.extend_from_slice(if default_empty {
        b"\ndefault_stdin=--stdin-or-empty"
    } else {
        b"\ndefault_stdin=-"
    });
    out.extend_from_slice(b"\nset_value_type() {\n  case \"$1\" in\n");
    out.extend_from_slice(
        table
            .as_deref()
            .unwrap_or(b"*) value_type='json-only' ;;\n"),
    );
    out.extend_from_slice(b"  esac\n}\n");
    out.extend_from_slice(include_bytes!("tool.sh"));
    out
}

fn is_option_name(name: &str) -> bool {
    !name.is_empty() && !name.contains(['=', '\0'])
}

fn option_value(name: &str, hint: &str, text: &str) -> Result<JsonValue, String> {
    if hint == "forbidden" {
        return Err(format!("unknown option --{name}"));
    }
    if hint == "string" {
        return Ok(JsonValue::Str(text.into()));
    }
    if let Ok(value) = JsonValue::parse(text) {
        let kind = help::json_type(&value);
        if hint == "auto"
            || hint.split('|').any(|allowed| {
                allowed == kind
                    || (allowed == "number" && value.is_number())
                    || (allowed == "integer"
                        && value.as_f64().map(|n| n.fract() == 0.0).unwrap_or(false))
            })
        {
            return Ok(value);
        }
    }
    if hint == "auto" || hint.split('|').any(|kind| kind == "string") {
        return Ok(JsonValue::Str(text.into()));
    }
    Err(format!(
        "--{name} expects a JSON value of type {}",
        hint.replace('|', " or ")
    ))
}

#[allow(unknown_lints)]
#[allow(clippy::manual_is_multiple_of, clippy::chunks_exact_to_as_chunks)]
fn named_input(fields: &[OsString]) -> Result<Vec<u8>, String> {
    if fields.len() % 3 != 0 || fields.is_empty() {
        return Err("invalid named arguments".to_string());
    }
    let mut object = JsonValue::object();
    for chunk in fields.chunks_exact(3) {
        let name = chunk[0]
            .to_str()
            .ok_or_else(|| "option name must be UTF-8".to_string())?;
        let hint = chunk[1]
            .to_str()
            .ok_or_else(|| "invalid option type".to_string())?;
        let value = chunk[2]
            .to_str()
            .ok_or_else(|| "option value must be UTF-8".to_string())?;
        if object.get(name).is_some() {
            return Err(format!("duplicate option --{name}"));
        }
        object.insert(name, option_value(name, hint, value)?);
    }
    Ok(object.to_string_compact().into_bytes())
}

/// Parses tool CLI input arguments and extracts any leading `--omni-project <f1,f2>` flag.
pub fn input_with_projection(args: &[OsString]) -> Result<ParsedToolInput, String> {
    let mut projection: Option<Vec<String>> = None;
    let mut rest = args;
    if let Some((first, tail)) = rest.split_first() {
        if let Some(first_str) = first.to_str() {
            if first_str == "--omni-project" {
                let (val, after) = tail.split_first().ok_or_else(|| {
                    "--omni-project requires a comma-separated field list".to_string()
                })?;
                let val_str = val
                    .to_str()
                    .ok_or_else(|| "--omni-project value must be UTF-8".to_string())?;
                let fields: Vec<String> = val_str
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if fields.is_empty() {
                    return Err("--omni-project requires at least one field name".to_string());
                }
                projection = Some(fields);
                rest = after;
            } else if let Some(val_str) = first_str.strip_prefix("--omni-project=") {
                let fields: Vec<String> = val_str
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if fields.is_empty() {
                    return Err("--omni-project requires at least one field name".to_string());
                }
                projection = Some(fields);
                rest = tail;
            }
        }
    }
    let arguments = input(rest)?;
    Ok(ParsedToolInput {
        arguments,
        projection,
    })
}

pub fn input(args: &[OsString]) -> Result<Vec<u8>, String> {
    if args.is_empty() {
        return Ok(b"{}".to_vec());
    }
    if let [mode, fields @ ..] = args {
        if mode == "--fields" {
            let bytes = named_input(fields)?;
            if bytes.len() > MAX_TOOL_INPUT {
                return Err("tool arguments exceed 8 MiB".to_string());
            }
            return Ok(bytes);
        }
    }
    let default_empty = matches!(args, [arg] if arg == "--stdin-or-empty");
    let stdin = default_empty || matches!(args, [arg] if arg == "-");
    let bytes = if stdin {
        let mut bytes = Vec::new();
        io::stdin()
            .lock()
            .take(MAX_TOOL_INPUT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        bytes
    } else {
        let arg = match args {
            [arg] => arg,
            _ => return Err("expected one JSON object or - for stdin".to_string()),
        };
        arg.to_string_lossy().into_owned().into_bytes()
    };
    if bytes.len() > MAX_TOOL_INPUT {
        return Err("tool arguments exceed 8 MiB".to_string());
    }
    if default_empty && bytes.is_empty() {
        return Ok(b"{}".to_vec());
    }
    if stdin && bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(
            "expected a JSON object on stdin; use {} for a call with no arguments".to_string(),
        );
    }
    let parsed = JsonValue::parse_slice(&bytes).map_err(|_| {
        if stdin {
            "expected a JSON object on stdin".to_string()
        } else {
            "expected a JSON object".to_string()
        }
    })?;
    if !parsed.is_object() {
        return Err(if stdin {
            "expected a JSON object on stdin".to_string()
        } else {
            "expected a JSON object".to_string()
        });
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;

    #[test]
    fn parses_omni_project_and_named_fields() {
        let args: Vec<OsString> = vec![
            "--omni-project".into(),
            "id,status".into(),
            "--fields".into(),
            "limit".into(),
            "integer".into(),
            "10".into(),
        ];
        let parsed = input_with_projection(&args).unwrap();
        assert_eq!(
            parsed.projection,
            Some(vec!["id".to_string(), "status".to_string()])
        );
        let obj = JsonValue::parse_slice(&parsed.arguments).unwrap();
        assert_eq!(obj, json!({"limit": 10}));
    }

    #[test]
    fn script_includes_omni_project_without_shadowing() {
        let desc = json!({
            "description": "List items",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "omni-project": { "type": "string" }
                }
            }
        });
        let s =
            String::from_utf8(script(Path::new("/usr/bin/omni-fs-helper"), "list", &desc)).unwrap();
        assert!(s.contains("--omni-project"));
        assert!(s.contains("-- --omni-project"));
        assert!(s.contains("helper_prefix=''"));

        let s_omni =
            String::from_utf8(script(Path::new("/usr/local/bin/omni"), "list", &desc)).unwrap();
        assert!(s_omni.contains("helper_prefix='__vfs-helper'"));
    }
}
