//! Minimal in-guest PID 1 / vsock daemon protocol for Firecracker & Cloud Hypervisor microVMs.
//! Designed for static musl compilation to eliminate systemd/cloud-init boot overhead.

pub mod protocol;
#[cfg(target_os = "linux")]
pub mod server;

pub use protocol::{GuestRequest, GuestResponse};
#[cfg(target_os = "linux")]
pub use server::{handle_request, serve_unix, serve_vsock};
