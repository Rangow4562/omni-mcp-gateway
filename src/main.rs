#![forbid(unsafe_code)]
//! `omni-gateway` Binary Entrypoint.
//! Starts the multi-threaded HTTP/1.1 & JSON-RPC 2.0 Gateway Server or dispatches CLI subcommands.

use omni_mcp::config::get_config;
use omni_mcp::extension::run_aifx_cli;
use omni_mcp::server::run_server;
use std::env;
use std::process;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    // Support stdio MCP server mode for harness agents and MCP plugins
    if let Some(first) = args.first() {
        if first == "--version" || first == "-V" || first == "-v" || first == "version" {
            println!("omni-mcp v{}", env!("CARGO_PKG_VERSION"));
            process::exit(0);
        }
        if first == "--help" || first == "-h" || first == "help" {
            process::exit(run_aifx_cli(&args));
        }
        if first == "--stdio" || first == "stdio" || first == "serve-stdio" {
            let mut server_name = None;
            let mut group_slug = None;
            let mut i = 1;
            while i < args.len() {
                if (args[i] == "--server" || args[i] == "-s") && i + 1 < args.len() {
                    server_name = Some(args[i + 1].as_str());
                    i += 2;
                } else if (args[i] == "--group" || args[i] == "-g") && i + 1 < args.len() {
                    group_slug = Some(args[i + 1].as_str());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if server_name.is_some() && group_slug.is_some() {
                eprintln!("[!] Error: --server and --group cannot be combined in --stdio mode");
                process::exit(2);
            }
            process::exit(omni_mcp::server::run_stdio_server(server_name, group_slug));
        }
        match first.as_str() {
            "mcp"
            | "aifx"
            | "omni"
            | "list"
            | "search"
            | "call"
            | "bench"
            | "codemode"
            | "exec"
            | "types"
            | "resume"
            | "simulate"
            | "dst"
            | "bench-codemode"
            | "bench-sandbox"
            | "import"
            | "migrate"
            | "wasm"
            | "skills"
            | "plugin"
            | "fs"
            | "mount"
            | "virtiofs"
            | "__vfs-helper"
            | "mock-echo-mcp"
            | "mock-bidirectional-mcp" => {
                process::exit(run_aifx_cli(&args));
            }
            _ => {}
        }
    }

    let mut cfg = get_config();
    if args.iter().any(|a| a == "--demo") {
        cfg.demo_seed = true;
        omni_mcp::config::set_config(cfg.clone());
    }
    let host = cfg.host.clone();
    let port = args
        .iter()
        .find_map(|s| s.parse::<u16>().ok())
        .unwrap_or(cfg.port);

    if let Err(err) = cfg.validate_bind(&host) {
        eprintln!("[!] Configuration Error: {}", err);
        process::exit(1);
    }

    if let Err(err) = run_server(&host, port) {
        eprintln!("[!] Error running Omni MCP Gateway: {}", err);
        process::exit(1);
    }
}
