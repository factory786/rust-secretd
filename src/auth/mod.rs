pub mod manager;
pub mod master;
pub mod profile;
pub mod providers;

pub use profile::{Profile, ProviderKind};

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("authentication failed")]
    InvalidCredentials,
    #[error("profile is disabled")]
    Disabled,
    #[error("profile not found")]
    NotFound,
    #[error("authentication factor count mismatch")]
    FactorCount,
    #[error("unsupported operation: {0}")]
    Unsupported(String),
    #[error("unsupported format version")]
    UnsupportedVersion,
    #[error(transparent)]
    Crypto(#[from] crate::crypto::CryptoError),
}
