pub mod auth;
pub mod cli;
pub mod crypto;
pub mod daemon;
pub mod ipc;
pub mod vault;

pub const PROTOCOL_VERSION: u16 = 3;
pub const VAULT_FORMAT_VERSION: u16 = 3;
/// Oldest container format this build can read and migrate in memory.
pub const MIN_SUPPORTED_VAULT_FORMAT_VERSION: u16 = 1;
/// First format version whose entry records carry a user identifier.
pub const ENTRY_IDENTIFIER_FORMAT_VERSION: u16 = 2;
/// First format version whose profile records carry a user identifier.
pub const PROFILE_IDENTIFIER_FORMAT_VERSION: u16 = 3;
