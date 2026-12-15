use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::crypto::{
    self,
    kdf::{self, KdfParams},
    key_wrapping::{self, WrappedKey},
    Key, SALT_LEN,
};

use super::AuthError;

/// Authentication factor type stored as a vault-level entity.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FactorKind {
    Password,
    File,
    Bluetooth,
    Fingerprint,
}

impl FactorKind {
    /// Password and file factors derive a key from user-supplied secret bytes.
    /// Bluetooth and fingerprint factors remain non-functional until a real
    /// provider is implemented.
    pub fn is_functional(self) -> bool {
        matches!(self, FactorKind::Password | FactorKind::File)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            FactorKind::Password => "password",
            FactorKind::File => "file",
            FactorKind::Bluetooth => "bluetooth",
            FactorKind::Fingerprint => "fingerprint",
        }
    }
}

impl fmt::Display for FactorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Password retention policy. Only password factors carry a mode.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordMode {
    /// Cache the derived factor key in daemon memory while the vault is
    /// unlocked. The password itself is never cached or persisted.
    Retained,
    /// Never cache the factor key; require the password whenever it is used.
    Session,
}

impl PasswordMode {
    pub fn as_str(self) -> &'static str {
        match self {
            PasswordMode::Retained => "retained",
            PasswordMode::Session => "session",
        }
    }
}

impl fmt::Display for PasswordMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Public KDF parameters and an authenticated verifier for a functional factor.
/// The verifier is a random check value wrapped with the factor-derived key.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FactorProtection {
    pub salt: Vec<u8>,
    pub kdf: KdfParams,
    pub verifier: WrappedKey,
}

/// A vault-level authentication factor.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Factor {
    pub id: String,
    pub identifier: String,
    pub name: String,
    pub description: String,
    pub kind: FactorKind,
    pub password_mode: Option<PasswordMode>,
    pub protection: Option<FactorProtection>,
    pub format_version: u16,
}

/// Human-facing metadata for adding a factor. The secret is supplied
/// separately so it never becomes part of serialized metadata.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FactorInput {
    pub identifier: String,
    pub name: String,
    pub description: String,
    pub kind: FactorKind,
    pub password_mode: Option<PasswordMode>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FactorSummary {
    pub id: String,
    pub identifier: String,
    pub name: String,
    pub description: String,
    pub kind: FactorKind,
    pub password_mode: Option<PasswordMode>,
    pub functional: bool,
    pub cached: bool,
    pub profile_count: usize,
}

/// A secret supplied for one factor during profile creation or unlock.
#[derive(Serialize, Deserialize, Clone)]
pub struct FactorCredential {
    pub factor_id: String,
    pub secret: Vec<u8>,
}

impl Drop for FactorCredential {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// A combined metadata and/or secret update for a factor.
#[derive(Default)]
pub struct FactorUpdate<'a> {
    pub identifier: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub password_mode: Option<PasswordMode>,
    pub old_secret: Option<&'a [u8]>,
    pub new_secret: Option<&'a [u8]>,
}

struct FactorMetadata {
    id: String,
    identifier: String,
    name: String,
    description: String,
    kind: FactorKind,
    password_mode: Option<PasswordMode>,
}

impl Factor {
    pub fn new(
        id: String,
        input: FactorInput,
        secret: Option<&[u8]>,
        vault_id: &[u8],
    ) -> Result<Self, AuthError> {
        let FactorInput {
            identifier,
            name,
            description,
            kind,
            password_mode,
        } = input;
        let metadata = FactorMetadata {
            id,
            identifier,
            name,
            description,
            kind,
            password_mode,
        };

        match kind {
            FactorKind::Password => {
                if password_mode.is_none() {
                    return Err(AuthError::InvalidFactor(
                        "password factors require a password mode".into(),
                    ));
                }
                Self::new_protected(metadata, secret, vault_id)
            }
            FactorKind::File => {
                if password_mode.is_some() {
                    return Err(AuthError::InvalidFactor(
                        "file factors do not use a password mode".into(),
                    ));
                }
                Self::new_protected(metadata, secret, vault_id)
            }
            FactorKind::Bluetooth | FactorKind::Fingerprint => {
                if password_mode.is_some() {
                    return Err(AuthError::InvalidFactor(
                        "this factor type does not use a password mode".into(),
                    ));
                }
                if secret.is_some() {
                    return Err(AuthError::InvalidFactor(
                        "this factor type does not accept a secret".into(),
                    ));
                }
                Ok(Self {
                    id: metadata.id,
                    identifier: metadata.identifier,
                    name: metadata.name,
                    description: metadata.description,
                    kind: metadata.kind,
                    password_mode: None,
                    protection: None,
                    format_version: crate::VAULT_FORMAT_VERSION,
                })
            }
        }
    }

    fn new_protected(
        metadata: FactorMetadata,
        secret: Option<&[u8]>,
        vault_id: &[u8],
    ) -> Result<Self, AuthError> {
        let secret = secret
            .filter(|secret| !secret.is_empty())
            .ok_or(AuthError::MissingFactorSecret)?;
        let salt = crypto::random_bytes::<SALT_LEN>().to_vec();
        let kdf = KdfParams::default();
        let factor_key = kdf::derive_key_bytes(secret, &salt, &kdf)?;
        let check = Key::generate();
        let verifier = key_wrapping::wrap(
            &factor_key,
            &check,
            &crypto::aad_factor_verifier(vault_id, &metadata.id),
        )?;
        Ok(Self {
            id: metadata.id,
            identifier: metadata.identifier,
            name: metadata.name,
            description: metadata.description,
            kind: metadata.kind,
            password_mode: metadata.password_mode,
            protection: Some(FactorProtection {
                salt,
                kdf,
                verifier,
            }),
            format_version: crate::VAULT_FORMAT_VERSION,
        })
    }

    /// Derive and verify a factor key from user-supplied secret bytes.
    pub fn unlock_key(&self, secret: &[u8], vault_id: &[u8]) -> Result<Key, AuthError> {
        if !self.kind.is_functional() {
            return Err(AuthError::UnsupportedFactor(self.kind.to_string()));
        }
        let protection = self
            .protection
            .as_ref()
            .ok_or(AuthError::InvalidFactor("missing factor protection".into()))?;
        let key = kdf::derive_key_bytes(secret, &protection.salt, &protection.kdf)?;
        key_wrapping::unwrap(
            &key,
            &protection.verifier,
            &crypto::aad_factor_verifier(vault_id, &self.id),
        )
        .map_err(|_| AuthError::InvalidCredentials)?;
        Ok(key)
    }

    pub fn summary(&self, cached: bool, profile_count: usize) -> FactorSummary {
        FactorSummary {
            id: self.id.clone(),
            identifier: self.identifier.clone(),
            name: self.name.clone(),
            description: self.description.clone(),
            kind: self.kind,
            password_mode: self.password_mode,
            functional: self.kind.is_functional(),
            cached,
            profile_count,
        }
    }
}
