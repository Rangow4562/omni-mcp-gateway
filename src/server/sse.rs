//! Sync & Non-Blocking Async Server-Sent Events (SSE) Streaming for `/api/v1/events`
//! and MCP `2026-07-28` `POST subscriptions/listen` push streams.

use super::auth::is_origin_allowed;
use super::http_codec::get_header;
use super::mcp_router::INTERNAL_MCP_SSE_SCOPE_HEADER;
use super::{GatewayEvent, ProductionGatewayContext};
use crate::json::JsonValue;
use std::collections::HashMap;
use std::io::Write;
use std::thread;
use std::time::Duration;

fn build_sse_response_headers_with_extra(
    ctx: &ProductionGatewayContext,
    headers: &HashMap<String, String>,
    extra_headers: &[(String, String)],
) -> String {
    let mut hdr = String::from(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: close\r\nX-Accel-Buffering: no\r\n",
    );
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case(INTERNAL_MCP_SSE_SCOPE_HEADER) {
            continue;
        }
        hdr.push_str(&format!("{}: {}\r\n", k, v));
    }
    if let Some(origin) = get_header(headers, "origin") {
        if is_origin_allowed(
            origin,
            &ctx.config.cors_allowed_origins,
            get_header(headers, "host"),
        ) {
            if ctx.config.cors_allowed_origins == "*" {
                hdr.push_str("Access-Control-Allow-Origin: *\r\n");
            } else {
                hdr.push_str(&format!(
                    "Access-Control-Allow-Origin: {}\r\nVary: Origin\r\n",
                    origin
                ));
            }
        }
    }
    hdr.push_str("\r\n");
    hdr
}

fn build_sse_response_headers(
    ctx: &ProductionGatewayContext,
    headers: &HashMap<String, String>,
) -> String {
    build_sse_response_headers_with_extra(ctx, headers, &[])
}

fn scope_matches_server(
    ctx: &ProductionGatewayContext,
    scope: &str,
    server_name: Option<&str>,
) -> bool {
    if scope == "global" {
        return true;
    }
    if let Some(svc) = scope.strip_prefix("service:") {
        return server_name.map(|s| s == svc).unwrap_or(true);
    }
    if let Some(slug) = scope.strip_prefix("group:") {
        let Some(srv) = server_name else {
            return true;
        };
        return ctx
            .registry
            .get_tool_group(slug)
            .map(|g| g.entries.iter().any(|e| e.server_name == srv))
            .unwrap_or(false);
    }
    true
}

/// Translates an internal `GatewayEvent` into zero or more standard MCP JSON-RPC 2.0
/// notification objects scoped to `scope` (`global`, `service:<name>`, or `group:<slug>`).
pub(crate) fn gateway_event_to_mcp_notifications(
    ctx: &ProductionGatewayContext,
    scope: &str,
    ev: &GatewayEvent,
) -> Vec<JsonValue> {
    let mut out = Vec::new();
    match ev.event_type.as_str() {
        "server.updated" | "tool.updated" | "registry.wasm_tool_registered" => {
            let srv = ev
                .payload
                .get("server_name")
                .or_else(|| ev.payload.get("server"))
                .and_then(|v| v.as_str());
            if scope_matches_server(ctx, scope, srv) {
                out.push(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/tools/list_changed"
                }));
            }
        }
        "registry.reloaded" | "registry.config_imported" => {
            out.push(json!({
                "jsonrpc": "2.0",
                "method": "notifications/tools/list_changed"
            }));
        }
        "group.updated" => {
            let slug = ev.payload.get("slug").and_then(|v| v.as_str());
            let relevant = scope == "global"
                || scope
                    .strip_prefix("group:")
                    .map(|g| slug.map(|s| s == g).unwrap_or(true))
                    .unwrap_or(false);
            if relevant {
                out.push(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/tools/list_changed"
                }));
            }
        }
        "skills.saved" | "skills.updated" | "skills.deleted" => {
            let slug = ev.payload.get("slug").and_then(|v| v.as_str());
            let group_slug = ev
                .payload
                .get("group_slug")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty());
            let server_scope = ev
                .payload
                .get("server_scope")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty());
            let relevant = if scope == "global" {
                true
            } else if let Some(g) = scope.strip_prefix("group:") {
                let group_ok = group_slug.map(|gs| gs == g).unwrap_or(true);
                let server_ok = match server_scope {
                    Some(ss) => scope_matches_server(ctx, scope, Some(ss)),
                    None => true,
                };
                group_ok && server_ok
            } else if let Some(s) = scope.strip_prefix("service:") {
                // Group-only skills are not exposed on standalone `/<service>/mcp` routes.
                group_slug.is_none() && server_scope.map(|ss| ss == s).unwrap_or(true)
            } else {
                true
            };
            if relevant {
                out.push(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/resources/list_changed"
                }));
                if let Some(sk) = slug.filter(|s| !s.is_empty()) {
                    let uri = format!("skill://{}/SKILL.md", sk);
                    if ctx.subscriptions.is_subscribed(scope, &uri) {
                        out.push(json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/resources/updated",
                            "params": { "uri": uri }
                        }));
                    }
                }
            }
        }
        "resource.updated" => {
            if let Some(uri) = ev
                .payload
                .get("uri")
                .and_then(|v| v.as_str())
                .filter(|u| !u.is_empty())
            {
                if ctx.subscriptions.is_subscribed(scope, uri) {
                    out.push(json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/resources/updated",
                        "params": { "uri": uri }
                    }));
                }
            }
        }
        _ => {}
    }
    out
}

fn format_mcp_sse_frame(seq: u64, notif: &JsonValue) -> String {
    format!(
        "id: {}\nevent: message\ndata: {}\n\n",
        seq,
        notif.to_string_compact()
    )
}

/// Synchronous SSE event stream writer for `--no-default-features` / blocking stream handlers.
pub(crate) fn stream_sse_sync<W: Write>(
    writer: &mut W,
    ctx: &ProductionGatewayContext,
    headers: &HashMap<String, String>,
    initial_body: &[u8],
) {
    let hdr = build_sse_response_headers(ctx, headers);
    if writer.write_all(hdr.as_bytes()).is_err()
        || writer.write_all(initial_body).is_err()
        || writer.flush().is_err()
    {
        return;
    }

    let mut last_seq = ctx.event_bus.latest_seq();
    let mut idle_ticks = 0u32;
    loop {
        thread::sleep(Duration::from_millis(500));
        let new_events = ctx.event_bus.since(last_seq);
        if !new_events.is_empty() {
            idle_ticks = 0;
            for ev in new_events {
                last_seq = ev.seq;
                let frame = format!(
                    "id: {}\nevent: {}\ndata: {}\n\n",
                    ev.seq,
                    ev.event_type,
                    ev.payload.to_string_compact()
                );
                if writer.write_all(frame.as_bytes()).is_err() || writer.flush().is_err() {
                    return;
                }
            }
        } else {
            idle_ticks += 1;
            if idle_ticks >= 30 {
                idle_ticks = 0;
                if writer.write_all(b": keepalive\n\n").is_err() || writer.flush().is_err() {
                    return;
                }
            }
        }
    }
}

/// Synchronous MCP `2026-07-28` `POST subscriptions/listen` SSE push stream writer.
pub(crate) fn stream_mcp_subscriptions_sync<W: Write>(
    writer: &mut W,
    ctx: &ProductionGatewayContext,
    headers: &HashMap<String, String>,
    extra_headers: &[(String, String)],
    scope: &str,
) {
    let hdr = build_sse_response_headers_with_extra(ctx, headers, extra_headers);
    if writer.write_all(hdr.as_bytes()).is_err() || writer.flush().is_err() {
        return;
    }

    let mut last_seq = if let Some(resume_seq) =
        get_header(headers, "last-event-id").and_then(|v| v.trim().parse::<u64>().ok())
    {
        let (replayed, snap_latest) = ctx.event_bus.since_with_latest(resume_seq);
        if resume_seq > snap_latest {
            // Post-restart or future Last-Event-ID: anchor at current head so new events flow.
            snap_latest
        } else {
            let mut cursor = resume_seq;
            for ev in replayed {
                cursor = ev.seq;
                for notif in gateway_event_to_mcp_notifications(ctx, scope, &ev) {
                    let frame = format_mcp_sse_frame(ev.seq, &notif);
                    if writer.write_all(frame.as_bytes()).is_err() || writer.flush().is_err() {
                        return;
                    }
                }
            }
            cursor.max(snap_latest)
        }
    } else {
        ctx.event_bus.latest_seq()
    };

    let mut idle_ticks = 0u32;
    loop {
        thread::sleep(Duration::from_millis(250));
        let new_events = ctx.event_bus.since(last_seq);
        if !new_events.is_empty() {
            idle_ticks = 0;
            for ev in new_events {
                last_seq = ev.seq;
                for notif in gateway_event_to_mcp_notifications(ctx, scope, &ev) {
                    let frame = format_mcp_sse_frame(ev.seq, &notif);
                    if writer.write_all(frame.as_bytes()).is_err() || writer.flush().is_err() {
                        return;
                    }
                }
            }
        } else {
            idle_ticks += 1;
            if idle_ticks >= 60 {
                idle_ticks = 0;
                if writer.write_all(b": keepalive\n\n").is_err() || writer.flush().is_err() {
                    return;
                }
            }
        }
    }
}

/// Non-blocking `tokio` async SSE event stream writer supporting both HTTP and native async HTTPS/mTLS.
#[cfg(feature = "async-runtime")]
pub(crate) async fn stream_sse_async<W>(
    writer: &mut W,
    ctx: &ProductionGatewayContext,
    headers: &HashMap<String, String>,
    initial_body: &[u8],
    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
) where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    use tokio::sync::broadcast::error::RecvError;

    let mut rx = ctx.event_bus.subscribe();
    let mut last_seq = ctx.event_bus.latest_seq();
    let hdr = build_sse_response_headers(ctx, headers);
    if writer.write_all(hdr.as_bytes()).await.is_err()
        || writer.write_all(initial_body).await.is_err()
        || writer.flush().await.is_err()
    {
        return;
    }

    if *shutdown_rx.borrow() {
        return;
    }
    let mut keepalive = tokio::time::interval(Duration::from_secs(15));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await; // consume immediate first tick

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return;
                }
            }
            _ = keepalive.tick() => {
                if writer.write_all(b": keepalive\n\n").await.is_err()
                    || writer.flush().await.is_err()
                {
                    return;
                }
            }
            recv = rx.recv() => {
                match recv {
                    Ok(ev) => {
                        if ev.seq <= last_seq {
                            continue;
                        }
                        last_seq = ev.seq;
                        let frame = format!(
                            "id: {}\nevent: {}\ndata: {}\n\n",
                            ev.seq,
                            ev.event_type,
                            ev.payload.to_string_compact()
                        );
                        if writer.write_all(frame.as_bytes()).await.is_err()
                            || writer.flush().await.is_err()
                        {
                            return;
                        }
                    }
                    Err(RecvError::Lagged(_)) => {
                        for ev in ctx.event_bus.since(last_seq) {
                            last_seq = ev.seq;
                            let frame = format!(
                                "id: {}\nevent: {}\ndata: {}\n\n",
                                ev.seq,
                                ev.event_type,
                                ev.payload.to_string_compact()
                            );
                            if writer.write_all(frame.as_bytes()).await.is_err()
                                || writer.flush().await.is_err()
                            {
                                return;
                            }
                        }
                    }
                    Err(RecvError::Closed) => return,
                }
            }
        }
    }
}

/// Non-blocking `tokio` async MCP `2026-07-28` `POST subscriptions/listen` SSE push stream writer
/// with 0ms `EventBus` broadcast wakeups, `Last-Event-ID` replay, 15s keepalive, and clean shutdown.
#[cfg(feature = "async-runtime")]
pub(crate) async fn stream_mcp_subscriptions_async<W>(
    writer: &mut W,
    ctx: &ProductionGatewayContext,
    headers: &HashMap<String, String>,
    extra_headers: &[(String, String)],
    scope: &str,
    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
) where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    use tokio::sync::broadcast::error::RecvError;

    // Subscribe BEFORE snapshotting `since_with_latest()` / `latest_seq()` so zero events are missed
    // across header flush or replay writes.
    let mut rx = ctx.event_bus.subscribe();
    let replay_snapshot = get_header(headers, "last-event-id")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|resume_seq| (resume_seq, ctx.event_bus.since_with_latest(resume_seq)));
    let initial_latest = ctx.event_bus.latest_seq();

    let hdr = build_sse_response_headers_with_extra(ctx, headers, extra_headers);
    if writer.write_all(hdr.as_bytes()).await.is_err() || writer.flush().await.is_err() {
        return;
    }

    let mut last_seq = if let Some((resume_seq, (replayed, snap_latest))) = replay_snapshot {
        if resume_seq > snap_latest {
            // Post-restart or future Last-Event-ID: anchor at snap_latest so new events are delivered.
            snap_latest
        } else {
            let mut cursor = resume_seq;
            for ev in replayed {
                cursor = ev.seq;
                for notif in gateway_event_to_mcp_notifications(ctx, scope, &ev) {
                    let frame = format_mcp_sse_frame(ev.seq, &notif);
                    if writer.write_all(frame.as_bytes()).await.is_err()
                        || writer.flush().await.is_err()
                    {
                        return;
                    }
                }
            }
            cursor.max(snap_latest)
        }
    } else {
        initial_latest
    };

    if *shutdown_rx.borrow() {
        return;
    }
    let mut keepalive = tokio::time::interval(Duration::from_secs(15));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await;

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return;
                }
            }
            _ = keepalive.tick() => {
                if writer.write_all(b": keepalive\n\n").await.is_err()
                    || writer.flush().await.is_err()
                {
                    return;
                }
            }
            recv = rx.recv() => {
                match recv {
                    Ok(ev) => {
                        if ev.seq <= last_seq {
                            continue;
                        }
                        last_seq = ev.seq;
                        for notif in gateway_event_to_mcp_notifications(ctx, scope, &ev) {
                            let frame = format_mcp_sse_frame(ev.seq, &notif);
                            if writer.write_all(frame.as_bytes()).await.is_err()
                                || writer.flush().await.is_err()
                            {
                                return;
                            }
                        }
                    }
                    Err(RecvError::Lagged(_)) => {
                        for ev in ctx.event_bus.since(last_seq) {
                            last_seq = ev.seq;
                            for notif in gateway_event_to_mcp_notifications(ctx, scope, &ev) {
                                let frame = format_mcp_sse_frame(ev.seq, &notif);
                                if writer.write_all(frame.as_bytes()).await.is_err()
                                    || writer.flush().await.is_err()
                                {
                                    return;
                                }
                            }
                        }
                    }
                    Err(RecvError::Closed) => return,
                }
            }
        }
    }
}
