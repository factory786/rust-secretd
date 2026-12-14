pub mod manager;
pub mod master;
pub mod profile;
pub mod providers;

pub use profile::{
    Factor, FactorKind, FactorProtection, FactorSummary, Profile, ProfileInput, ProfileSummary,
};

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
    #[error("profile requires at least one functional password factor")]
    NoFunctionalFactor,
    #[error("unsupported operation: {0}")]
    Unsupported(String),
    #[error("unsupported format version")]
    UnsupportedVersion,
    #[error(transparent)]
    Crypto(#[from] crate::crypto::CryptoError),
}
