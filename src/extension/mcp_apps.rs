//! MCP Apps Extension (`io.modelcontextprotocol/apps`, v7.0.0).
//!
//! Serves self-contained inline HTML/CSS/JS Governance Studio views over `resources/list`
//! and `resources/read` (`mimeType: "text/html;profile=mcp-app"`), communicating with the
//! host IDE/client exclusively via MCP Apps `window.parent.postMessage` JSON-RPC 2.0
//! (zero external `/assets/*` fetches, sandboxed-iframe safe).

use crate::json::JsonValue;
use crate::models::MCP_APP_MIME_TYPE;

pub const UI_URI_APPROVAL_CARD: &str = "ui://omni/approval-card";
pub const UI_URI_TASK_DRAWER: &str = "ui://omni/task-drawer";
pub const UI_URI_CODEMODE_DST: &str = "ui://omni/codemode-dst";

const APPROVAL_CARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>OmniMCP — Inline Approval &amp; Saga Diff Card</title>
<style>
  :root { color-scheme: dark; --bg:#0b1120; --card:#111827; --border:#1f2937; --fg:#f3f4f6; --muted:#9ca3af; --ok:#10b981; --danger:#ef4444; --accent:#38bdf8; }
  body { margin:0; padding:16px; background:var(--bg); color:var(--fg); font:14px/1.5 system-ui,-apple-system,sans-serif; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; max-width:680px; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; background:rgba(56,189,248,.15); color:var(--accent); }
  h2 { margin:8px 0 4px; font-size:16px; }
  p { margin:0 0 12px; color:var(--muted); font-size:13px; }
  pre { background:#020617; border:1px solid var(--border); border-radius:6px; padding:10px; overflow:auto; font-size:12px; }
  .actions { display:flex; gap:10px; margin-top:14px; }
  button { border:0; border-radius:6px; padding:8px 14px; font-weight:600; cursor:pointer; }
  .approve { background:var(--ok); color:#042f2e; }
  .reject { background:var(--danger); color:#fff; }
  #status { margin-top:10px; font-size:12px; color:var(--accent); }
</style>
</head>
<body>
<div class="card">
  <span class="badge">OMNIMCP HITL APPROVAL &amp; SAGA DIFF</span>
  <h2 id="title">Paused Execution Pending Human Approval</h2>
  <p id="subtitle">Review the suspended Code Mode frame and mutation diff before resuming.</p>
  <pre id="diff">Waiting for host context via MCP Apps postMessage...</pre>
  <div class="actions">
    <button class="approve" id="btn-approve">Approve &amp; Resume</button>
    <button class="reject" id="btn-reject">Reject &amp; Rollback Saga</button>
  </div>
  <div id="status"></div>
</div>
<script>
(function(){
  let frame = { execution_id: "", approval_token: "" };
  let rpcId = 1;
  function sendRpc(method, params) {
    window.parent.postMessage({ jsonrpc: "2.0", id: rpcId++, method, params }, "*");
  }
  window.addEventListener("message", function(ev) {
    const msg = ev.data || {};
    const payload = msg.params || msg.result || msg;
    if (payload && (payload.execution_id || payload.pending_approvals || payload.arguments)) {
      frame = payload;
      document.getElementById("title").textContent = "Approval Required: " + (payload.tool || payload.execution_id || "Mutation");
      document.getElementById("diff").textContent = JSON.stringify(payload, null, 2);
    }
  });
  document.getElementById("btn-approve").addEventListener("click", function() {
    sendRpc("tools/call", { name: "resume_codemode", arguments: { execution_id: frame.execution_id, approved: true } });
    document.getElementById("status").textContent = "Approval dispatched to host via MCP Apps JSON-RPC.";
  });
  document.getElementById("btn-reject").addEventListener("click", function() {
    sendRpc("tools/call", { name: "resume_codemode", arguments: { execution_id: frame.execution_id, approved: false } });
    document.getElementById("status").textContent = "Rejection & LIFO Saga rollback dispatched.";
  });
  sendRpc("ui/initialize", { app: "ui://omni/approval-card", version: "7.0.0" });
})();
</script>
</body>
</html>"#;

const TASK_DRAWER_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>OmniMCP — Live Task Progress Drawer</title>
<style>
  :root { color-scheme: dark; --bg:#0b1120; --card:#111827; --border:#1f2937; --fg:#f3f4f6; --muted:#9ca3af; --accent:#38bdf8; --danger:#ef4444; }
  body { margin:0; padding:16px; background:var(--bg); color:var(--fg); font:14px/1.5 system-ui,-apple-system,sans-serif; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; max-width:640px; }
  .bar-wrap { height:8px; background:#1f2937; border-radius:999px; overflow:hidden; margin:12px 0; }
  .bar { height:100%; width:15%; background:var(--accent); transition:width .25s ease; }
  .row { display:flex; justify-content:space-between; align-items:center; gap:8px; }
  button { border:0; border-radius:6px; padding:7px 12px; font-weight:600; cursor:pointer; background:var(--danger); color:#fff; }
  pre { background:#020617; border:1px solid var(--border); border-radius:6px; padding:10px; font-size:12px; overflow:auto; }
</style>
</head>
<body>
<div class="card">
  <div class="row">
    <strong id="task-title">MCP Task Drawer</strong>
    <button id="btn-cancel">Cancel Task</button>
  </div>
  <div class="bar-wrap"><div class="bar" id="bar"></div></div>
  <pre id="task-state">Polling tasks/get via MCP Apps postMessage...</pre>
</div>
<script>
(function(){
  let taskId = "";
  let rpcId = 1;
  function sendRpc(method, params) {
    window.parent.postMessage({ jsonrpc: "2.0", id: rpcId++, method, params }, "*");
  }
  window.addEventListener("message", function(ev) {
    const msg = ev.data || {};
    const t = (msg.result && msg.result.task) || msg.params || msg.result || msg;
    if (t && (t.taskId || t.task_id)) {
      taskId = t.taskId || t.task_id;
      document.getElementById("task-title").textContent = "Task " + taskId + " (" + (t.status || "working") + ")";
      const pct = t.status === "completed" ? 100 : (t.status === "cancelled" || t.status === "failed" ? 100 : 55);
      document.getElementById("bar").style.width = pct + "%";
      document.getElementById("task-state").textContent = JSON.stringify(t, null, 2);
    }
  });
  document.getElementById("btn-cancel").addEventListener("click", function() {
    if (taskId) sendRpc("tasks/cancel", { taskId });
  });
  setInterval(function() {
    if (taskId) sendRpc("tasks/get", { taskId });
  }, 2000);
  sendRpc("ui/initialize", { app: "ui://omni/task-drawer", version: "7.0.0" });
})();
</script>
</body>
</html>"#;

const CODEMODE_DST_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>OmniMCP — Code Mode DST &amp; Saga Trace Viewer</title>
<style>
  :root { color-scheme: dark; --bg:#0b1120; --card:#111827; --border:#1f2937; --fg:#f3f4f6; --muted:#9ca3af; --accent:#a78bfa; }
  body { margin:0; padding:16px; background:var(--bg); color:var(--fg); font:14px/1.5 system-ui,-apple-system,sans-serif; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; max-width:720px; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; background:rgba(167,139,250,.15); color:var(--accent); }
  pre { background:#020617; border:1px solid var(--border); border-radius:6px; padding:10px; font-size:12px; overflow:auto; }
</style>
</head>
<body>
<div class="card">
  <span class="badge">DETERMINISTIC SIMULATION &amp; LIFO SAGA TIMELINE</span>
  <h2 style="margin:8px 0 6px;font-size:16px;">Code Mode Dry-Run / Chaos Trace</h2>
  <pre id="trace">Waiting for simulate_codemode trace via MCP Apps postMessage...</pre>
</div>
<script>
(function(){
  window.addEventListener("message", function(ev) {
    const msg = ev.data || {};
    const data = msg.params || msg.result || msg;
    if (data && typeof data === "object") {
      document.getElementById("trace").textContent = JSON.stringify(data, null, 2);
    }
  });
  window.parent.postMessage({ jsonrpc: "2.0", id: 1, method: "ui/initialize", params: { app: "ui://omni/codemode-dst", version: "7.0.0" } }, "*");
})();
</script>
</body>
</html>"#;

/// Returns the `resources/list` entries for all built-in OmniMCP Apps views.
pub fn list_mcp_app_resources() -> Vec<JsonValue> {
    vec![
        json!({
            "uri": UI_URI_APPROVAL_CARD,
            "name": "Inline Approval & Saga Diff Card",
            "description": "Self-contained MCP App for reviewing paused APPROVAL_REQUIRED Code Mode frames and dispatching Approve/Reject actions.",
            "mimeType": MCP_APP_MIME_TYPE
        }),
        json!({
            "uri": UI_URI_TASK_DRAWER,
            "name": "Live Task Progress Drawer",
            "description": "Self-contained MCP App for polling tasks/get progress and triggering cooperative tasks/cancel.",
            "mimeType": MCP_APP_MIME_TYPE
        }),
        json!({
            "uri": UI_URI_CODEMODE_DST,
            "name": "Code Mode Dry-Run / DST Result Viewer",
            "description": "Self-contained MCP App for inspecting deterministic simulation traces, injected faults, and LIFO Saga rollbacks.",
            "mimeType": MCP_APP_MIME_TYPE
        }),
    ]
}

/// Resolves a `ui://omni/*` resource URI into its MCP Apps `resources/read` content item.
pub fn read_mcp_app_resource(uri: &str) -> Option<JsonValue> {
    let html = match uri {
        UI_URI_APPROVAL_CARD => APPROVAL_CARD_HTML,
        UI_URI_TASK_DRAWER => TASK_DRAWER_HTML,
        UI_URI_CODEMODE_DST => CODEMODE_DST_HTML,
        _ => return None,
    };
    Some(json!({
        "uri": uri,
        "mimeType": MCP_APP_MIME_TYPE,
        "text": html
    }))
}

/// Attaches `_meta: { "ui": { "resourceUri": resource_uri } }` onto an MCP JSON-RPC result object.
pub fn attach_mcp_app_ui_meta(result: &mut JsonValue, resource_uri: &str) {
    if !result.is_object() {
        return;
    }
    if let Some(meta) = result.get_mut("_meta") {
        if meta.is_object() {
            meta.insert("ui", json!({ "resourceUri": resource_uri }));
            return;
        }
    }
    result.insert("_meta", json!({ "ui": { "resourceUri": resource_uri } }));
}
