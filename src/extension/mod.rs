pub mod aifx;
pub mod file_uploads;
pub mod mcp_apps;
pub mod omni_mcp;
pub mod plugin;
pub mod vfs_approval;
#[cfg(feature = "vfs")]
pub mod vfs_bridge;
#[cfg(feature = "vfs")]
pub mod vfs_cli;
#[cfg(feature = "vfs")]
pub mod vfs_webdav;

pub use aifx::{run_aifx_cli, AifxCLI};
pub use omni_mcp::OmniMCPServer;
