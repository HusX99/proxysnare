//! High-performance read-only Model Context Protocol (MCP) server for ProxySnare.
//!
//! Pure Rust (`#![forbid(unsafe_code)]`), zero async runtime, zero outbound network,
//! 100% read-only workspace confinement, and exact parity with ProxySnare v2.4.0+
//! `SECURITY_PRESETS`, `HARDNESS_PROFILES`, 2-tier blind telemetry judge, sliding
//! advisory budget, HTTP Repeater/smuggling scoring, and `v: 2` `bans.json` schema.

#![forbid(unsafe_code)]

pub mod domain;
pub mod fs_jail;
pub mod protocol;
pub mod sanitize;
pub mod server;
pub mod tools;
pub mod transport;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use server::{serve_stdio, McpConfig, ProtocolEngine};
