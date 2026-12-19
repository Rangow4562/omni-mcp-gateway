//! Wasm ABI v3 Data-Plane Policy & Middleware Hooks (`v7.5.0`).
//!
//! Executes pure, side-effect-free WebAssembly modules in `PreToolCall` and `PostToolResult`
//! phases inside `MCPProxyGateway::handle_tools_call` with:
//! - True 0ns lock-free fast-path when no hooks are registered (`AtomicUsize` count)
//! - Compile-time no-op when the `sandbox-wasm` feature is disabled
//! - Default 50k fuel / 4 MiB memory sandbox limits (zero tool callbacks / file access)
//! - `allow` | `deny` | `mutate` decisions and configurable `fail_open` behavior.

use crate::json::JsonValue;
use crate::models::generate_ulid;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

/// Default per-hook Wasm instruction fuel cap (50k ops).
pub const DEFAULT_WASM_HOOK_MAX_FUEL: u64 = 50_000;
/// Default per-hook Wasm linear memory cap (4 MiB).
pub const DEFAULT_WASM_HOOK_MAX_MEMORY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WasmHookPhase {
    PreToolCall,
    PostToolResult,
}

impl WasmHookPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            WasmHookPhase::PreToolCall => "pre_tool_call",
            WasmHookPhase::PostToolResult => "post_tool_result",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pre_tool_call" | "pretoolcall" | "pre" => Some(WasmHookPhase::PreToolCall),
            "post_tool_result" | "posttoolresult" | "post" => Some(WasmHookPhase::PostToolResult),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct WasmPolicyHook {
    pub id: String,
    pub name: String,
    pub phase: WasmHookPhase,
    pub server_pattern: String,
    pub tool_pattern: String,
    pub wasm_module_base64: String,
    pub max_fuel: u64,
    pub max_memory_bytes: usize,
    pub fail_open: bool,
    pub enabled: bool,
}

impl WasmPolicyHook {
    pub fn to_json(&self) -> JsonValue {
        json!({
            "id": self.id.clone(),
            "name": self.name.clone(),
            "phase": self.phase.as_str(),
            "server_pattern": self.server_pattern.clone(),
            "tool_pattern": self.tool_pattern.clone(),
            "wasm_module_base64": self.wasm_module_base64.clone(),
            "max_fuel": self.max_fuel as i64,
            "max_memory_bytes": self.max_memory_bytes as i64,
            "fail_open": self.fail_open,
            "enabled": self.enabled
        })
    }

    pub fn from_json(val: &JsonValue) -> Result<Self, String> {
        let name = val
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Field 'name' is required for WasmPolicyHook".to_string())?
            .to_string();
        let id = val
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("hook_{}", generate_ulid()));
        let phase_str = val
            .get("phase")
            .and_then(|v| v.as_str())
            .unwrap_or("pre_tool_call");
        let phase = WasmHookPhase::from_str(phase_str).ok_or_else(|| {
            format!(
                "Invalid Wasm hook phase '{}': expected 'pre_tool_call' or 'post_tool_result'",
                phase_str
            )
        })?;
        let server_pattern = val
            .get("server_pattern")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("*")
            .to_string();
        let tool_pattern = val
            .get("tool_pattern")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("*")
            .to_string();
        let wasm_module_base64 = val
            .get("wasm_module_base64")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Field 'wasm_module_base64' is required for WasmPolicyHook".to_string())?
            .to_string();
        let max_fuel = val
            .get("max_fuel")
            .and_then(|v| v.as_i64())
            .filter(|&n| n > 0)
            .map(|n| n as u64)
            .unwrap_or(DEFAULT_WASM_HOOK_MAX_FUEL);
        let max_memory_bytes = val
            .get("max_memory_bytes")
            .and_then(|v| v.as_i64())
            .filter(|&n| n >= 65_536)
            .map(|n| n as usize)
            .unwrap_or(DEFAULT_WASM_HOOK_MAX_MEMORY_BYTES);
        let fail_open = val
            .get("fail_open")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let enabled = val.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
        Ok(Self {
            id,
            name,
            phase,
            server_pattern,
            tool_pattern,
            wasm_module_base64,
            max_fuel,
            max_memory_bytes,
            fail_open,
            enabled,
        })
    }

    pub fn matches(&self, server_name: &str, tool_name: &str) -> bool {
        self.enabled
            && glob_match(&self.server_pattern, server_name)
            && glob_match(&self.tool_pattern, tool_name)
    }
}

/// Simple `*` wildcard glob matcher for `server_pattern` and `tool_pattern`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] || p[pi] == '?') {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_ti = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Thread-safe in-memory registry of Wasm ABI v3 policy/middleware hooks with an `AtomicUsize`
/// counter for a 0ns fast-path when no enabled hooks are registered.
#[derive(Clone, Default)]
pub struct WasmPolicyHookRegistry {
    hooks: Arc<RwLock<Vec<WasmPolicyHook>>>,
    enabled_count: Arc<AtomicUsize>,
    generation: Arc<AtomicU64>,
}

impl WasmPolicyHookRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Initializes hooks from `OMNI_WASM_POLICY_HOOKS` JSON array environment variable if set.
    pub fn from_env() -> Self {
        let reg = Self::new();
        if let Ok(raw) = std::env::var("OMNI_WASM_POLICY_HOOKS") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                match JsonValue::parse(trimmed) {
                    Ok(JsonValue::Array(items)) => {
                        for item in items {
                            match WasmPolicyHook::from_json(&item) {
                                Ok(hook) => {
                                    if let Err(e) = reg.upsert(hook) {
                                        eprintln!(
                                            "[!] Skipping invalid OMNI_WASM_POLICY_HOOKS entry: {}",
                                            e
                                        );
                                    }
                                }
                                Err(e) => {
                                    eprintln!(
                                        "[!] Skipping malformed OMNI_WASM_POLICY_HOOKS entry: {}",
                                        e
                                    );
                                }
                            }
                        }
                    }
                    Ok(_) => {
                        eprintln!("[!] OMNI_WASM_POLICY_HOOKS must be a JSON array");
                    }
                    Err(e) => {
                        eprintln!("[!] Failed to parse OMNI_WASM_POLICY_HOOKS: {}", e);
                    }
                }
            }
        }
        reg
    }

    pub fn enabled_len(&self) -> usize {
        self.enabled_count.load(Ordering::Relaxed)
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    pub fn list(&self) -> Vec<WasmPolicyHook> {
        self.hooks.read().unwrap().clone()
    }

    pub fn upsert(&self, hook: WasmPolicyHook) -> Result<WasmPolicyHook, String> {
        #[cfg(feature = "sandbox-wasm")]
        {
            crate::data_plane::codemode::decode_wasm_base64(&hook.wasm_module_base64)?;
        }
        let mut guard = self.hooks.write().unwrap();
        if let Some(existing) = guard.iter_mut().find(|h| h.id == hook.id) {
            *existing = hook.clone();
        } else {
            guard.push(hook.clone());
        }
        let enabled = guard.iter().filter(|h| h.enabled).count();
        self.enabled_count.store(enabled, Ordering::Relaxed);
        self.generation.fetch_add(1, Ordering::Relaxed);
        Ok(hook)
    }

    pub fn delete(&self, id: &str) -> Option<WasmPolicyHook> {
        let mut guard = self.hooks.write().unwrap();
        let pos = guard.iter().position(|h| h.id == id)?;
        let removed = guard.remove(pos);
        let enabled = guard.iter().filter(|h| h.enabled).count();
        self.enabled_count.store(enabled, Ordering::Relaxed);
        self.generation.fetch_add(1, Ordering::Relaxed);
        Some(removed)
    }

    pub fn clear(&self) {
        let mut guard = self.hooks.write().unwrap();
        guard.clear();
        self.enabled_count.store(0, Ordering::Relaxed);
        self.generation.fetch_add(1, Ordering::Relaxed);
    }

    /// Evaluates matching `PreToolCall` hooks.
    /// Returns `Ok(Some(mutated_arguments))` if any hook mutated arguments, `Ok(None)` if
    /// allowed unchanged, or `Err((hook_id, reason))` if denied.
    #[cfg(feature = "sandbox-wasm")]
    pub fn evaluate_pre_tool_call(
        &self,
        server_name: &str,
        tool_name: &str,
        caller_actor: &str,
        is_mutation: bool,
        arguments: &JsonValue,
    ) -> Result<Option<JsonValue>, (String, String)> {
        if self.enabled_count.load(Ordering::Relaxed) == 0 {
            return Ok(None);
        }
        let matching: Vec<WasmPolicyHook> = {
            let guard = self.hooks.read().unwrap();
            guard
                .iter()
                .filter(|h| {
                    h.phase == WasmHookPhase::PreToolCall && h.matches(server_name, tool_name)
                })
                .cloned()
                .collect()
        };
        if matching.is_empty() {
            return Ok(None);
        }

        let mut current_args = arguments.clone();
        let mut mutated = false;
        for hook in &matching {
            let envelope = json!({
                "phase": "pre_tool_call",
                "hook_id": hook.id.clone(),
                "server": server_name,
                "tool": tool_name,
                "caller_actor": caller_actor,
                "is_mutation": is_mutation,
                "arguments": current_args.clone()
            });
            match run_single_hook(hook, &envelope, true) {
                HookOutcome::Allow => {}
                HookOutcome::Mutate(new_args) => {
                    current_args = new_args;
                    mutated = true;
                }
                HookOutcome::Deny(reason) => {
                    return Err((hook.id.clone(), reason));
                }
            }
        }
        if mutated {
            Ok(Some(current_args))
        } else {
            Ok(None)
        }
    }

    /// Compile-time no-op when `sandbox-wasm` feature is disabled.
    #[cfg(not(feature = "sandbox-wasm"))]
    #[inline(always)]
    pub fn evaluate_pre_tool_call(
        &self,
        _server_name: &str,
        _tool_name: &str,
        _caller_actor: &str,
        _is_mutation: bool,
        _arguments: &JsonValue,
    ) -> Result<Option<JsonValue>, (String, String)> {
        Ok(None)
    }

    /// Evaluates matching `PostToolResult` hooks.
    /// Returns `Ok(Some(mutated_result))` if any hook mutated the result, `Ok(None)` if
    /// allowed unchanged, or `Err((hook_id, reason))` if denied.
    #[cfg(feature = "sandbox-wasm")]
    pub fn evaluate_post_tool_result(
        &self,
        server_name: &str,
        tool_name: &str,
        caller_actor: &str,
        arguments: &JsonValue,
        result: &JsonValue,
    ) -> Result<Option<JsonValue>, (String, String)> {
        if self.enabled_count.load(Ordering::Relaxed) == 0 {
            return Ok(None);
        }
        let matching: Vec<WasmPolicyHook> = {
            let guard = self.hooks.read().unwrap();
            guard
                .iter()
                .filter(|h| {
                    h.phase == WasmHookPhase::PostToolResult && h.matches(server_name, tool_name)
                })
                .cloned()
                .collect()
        };
        if matching.is_empty() {
            return Ok(None);
        }

        let mut current_result = result.clone();
        let mut mutated = false;
        for hook in &matching {
            let envelope = json!({
                "phase": "post_tool_result",
                "hook_id": hook.id.clone(),
                "server": server_name,
                "tool": tool_name,
                "caller_actor": caller_actor,
                "arguments": arguments.clone(),
                "result": current_result.clone()
            });
            match run_single_hook(hook, &envelope, false) {
                HookOutcome::Allow => {}
                HookOutcome::Mutate(new_res) => {
                    current_result = new_res;
                    mutated = true;
                }
                HookOutcome::Deny(reason) => {
                    return Err((hook.id.clone(), reason));
                }
            }
        }
        if mutated {
            Ok(Some(current_result))
        } else {
            Ok(None)
        }
    }

    /// Compile-time no-op when `sandbox-wasm` feature is disabled.
    #[cfg(not(feature = "sandbox-wasm"))]
    #[inline(always)]
    pub fn evaluate_post_tool_result(
        &self,
        _server_name: &str,
        _tool_name: &str,
        _caller_actor: &str,
        _arguments: &JsonValue,
        _result: &JsonValue,
    ) -> Result<Option<JsonValue>, (String, String)> {
        Ok(None)
    }
}

#[cfg(feature = "sandbox-wasm")]
enum HookOutcome {
    Allow,
    Mutate(JsonValue),
    Deny(String),
}

#[cfg(feature = "sandbox-wasm")]
fn run_single_hook(hook: &WasmPolicyHook, envelope: &JsonValue, is_pre_phase: bool) -> HookOutcome {
    let wasm_bytes = match crate::data_plane::codemode::decode_wasm_base64(&hook.wasm_module_base64)
    {
        Ok(b) => b,
        Err(e) => {
            return if hook.fail_open {
                HookOutcome::Allow
            } else {
                HookOutcome::Deny(format!(
                    "Wasm policy hook '{}' invalid module (fail-closed): {}",
                    hook.name, e
                ))
            };
        }
    };
    let exec =
        crate::data_plane::codemode::WasmSandboxExecutor::new(hook.max_fuel, hook.max_memory_bytes);
    let out = exec.execute_wasm_abi_v3_policy(&wasm_bytes, envelope);
    if out.status != "OK" {
        return if hook.fail_open {
            HookOutcome::Allow
        } else {
            HookOutcome::Deny(format!(
                "Wasm policy hook '{}' failed (fail-closed): {}",
                hook.name,
                out.error
                    .unwrap_or_else(|| "unknown Wasm execution error".to_string())
            ))
        };
    }

    let action = out
        .result
        .get("action")
        .or_else(|| out.result.get("decision"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase());

    match action.as_deref() {
        Some("allow") => HookOutcome::Allow,
        Some("deny") => {
            let reason = out
                .result
                .get("reason")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(String::from)
                .unwrap_or_else(|| format!("Denied by Wasm policy hook '{}'", hook.name));
            HookOutcome::Deny(reason)
        }
        Some("mutate") => {
            let mutated_val = if is_pre_phase {
                out.result
                    .get("arguments")
                    .or_else(|| out.result.get("payload"))
                    .cloned()
            } else {
                out.result
                    .get("result")
                    .or_else(|| out.result.get("payload"))
                    .cloned()
            };
            match mutated_val {
                Some(v) => HookOutcome::Mutate(v),
                None if hook.fail_open => HookOutcome::Allow,
                None => HookOutcome::Deny(format!(
                    "Wasm policy hook '{}' returned 'mutate' without payload",
                    hook.name
                )),
            }
        }
        _ => {
            if hook.fail_open {
                HookOutcome::Allow
            } else {
                HookOutcome::Deny(format!(
                    "Wasm policy hook '{}' returned unrecognized decision (expected allow|deny|mutate)",
                    hook.name
                ))
            }
        }
    }
}
