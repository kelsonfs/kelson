pub mod archive;
pub mod auth;
pub mod bench;
pub mod cli_dx;
pub mod cli_verbs;
pub mod e2b_compat;
pub mod extensions;
pub mod git_http;
pub mod http;
pub mod lease;
pub mod mcp;
pub mod mcp_install;
pub mod observability;
pub mod process;
pub mod pty;
pub mod receipt;
pub mod state;

pub use extensions::{
    AppExtensions, AuthDecision, AuthPrincipal, AuthProvider, AuthRole, QuotaEnforcer, UsageEvent,
};
