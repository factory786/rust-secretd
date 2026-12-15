pub mod auth;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod daemon;
pub mod gui;
pub mod ipc;
pub mod vault;

pub const PROTOCOL_VERSION: u16 = 6;
pub const VAULT_FORMAT_VERSION: u16 = 6;
/// Oldest container format this build can read. Format 5 is the first
/// format with vault-level factor entities.
pub const MIN_SUPPORTED_VAULT_FORMAT_VERSION: u16 = 5;
