pub mod factor;
pub mod manager;
pub mod master;
pub mod profile;
pub mod providers;

pub use factor::{
    Factor, FactorCredential, FactorInput, FactorKind, FactorProtection, FactorSummary,
    FactorUpdate, PasswordMode,
};
pub use profile::{Profile, ProfileInput, ProfileSummary, WrappedFactorShare};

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
    #[error("profile requires at least one functional factor")]
    NoFunctionalFactor,
    #[error("invalid factor: {0}")]
    InvalidFactor(String),
    #[error("factor secret is required")]
    MissingFactorSecret,
    #[error("factor type is not functional: {0}")]
    UnsupportedFactor(String),
    #[error("unsupported operation: {0}")]
    Unsupported(String),
    #[error("unsupported format version")]
    UnsupportedVersion,
    #[error(transparent)]
    Crypto(#[from] crate::crypto::CryptoError),
}
