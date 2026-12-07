pub mod aifx;
pub mod file_uploads;
pub mod mcp_apps;
pub mod omni_mcp;
pub mod plugin;
#[cfg(feature = "vfs")]
pub mod vfs_bridge;
#[cfg(feature = "vfs")]
pub mod vfs_cli;

pub use aifx::{run_aifx_cli, AifxCLI};
pub use omni_mcp::OmniMCPServer;
