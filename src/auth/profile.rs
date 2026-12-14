use std::fmt;

use serde::{Deserialize, Serialize};

use crate::crypto::{
    self,
    kdf::{self, KdfParams},
    key_wrapping::{self, WrappedKey},
    secret_sharing, Key, SALT_LEN,
};

use super::AuthError;

/// Type of authentication factor declared by a profile.
///
/// Only [`FactorKind::Password`] is functional. The other kinds are persisted
/// as dummy descriptors so profiles can declare their intended shape; they
/// carry no key material and never authenticate.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FactorKind {
    Password,
    Bluetooth,
    Fido,
    Fingerprint,
}

impl FactorKind {
    pub fn is_functional(self) -> bool {
        matches!(self, FactorKind::Password)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            FactorKind::Password => "password",
            FactorKind::Bluetooth => "bluetooth",
            FactorKind::Fido => "fido",
            FactorKind::Fingerprint => "fingerprint",
        }
    }
}

impl fmt::Display for FactorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Cryptographic material for a functional password factor.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FactorProtection {
    pub salt: Vec<u8>,
    pub kdf: KdfParams,
    pub wrapped_share: WrappedKey,
}

/// A declared authentication factor. Dummy factors have no protection.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Factor {
    pub kind: FactorKind,
    pub protection: Option<FactorProtection>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FactorSummary {
    pub kind: FactorKind,
    pub functional: bool,
}

/// A session authentication profile. Each profile independently wraps the same
/// IMK; changing or removing one profile never affects another.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Profile {
    /// Internal, system-generated id bound into the profile's associated data.
    pub id: String,
    /// User-supplied identifier, unique within the vault.
    pub identifier: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub factors: Vec<Factor>,
    pub wrapped_imk: WrappedKey,
    pub format_version: u16,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProfileSummary {
    pub id: String,
    pub identifier: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub factors: Vec<FactorSummary>,
}

/// Human-facing metadata for a new profile.
#[derive(Clone, Debug)]
pub struct ProfileInput {
    pub id: String,
    pub identifier: String,
    pub name: String,
    pub description: String,
}

impl Profile {
    /// Create a single-factor password profile that wraps `imk` with a fresh
    /// random profile KEK.
    pub fn create_password(
        id: String,
        identifier: String,
        name: String,
        description: String,
        vault_id: &[u8],
        imk: &Key,
        password: &str,
    ) -> Result<Self, AuthError> {
        Self::create_password_factors(
            id,
            identifier,
            name,
            description,
            vault_id,
            imk,
            &[password.to_string()],
        )
    }

    /// Create a profile containing only password factors. Every password is
    /// required (AND) to reconstruct the profile KEK.
    pub fn create_password_factors(
        id: String,
        identifier: String,
        name: String,
        description: String,
        vault_id: &[u8],
        imk: &Key,
        passwords: &[String],
    ) -> Result<Self, AuthError> {
        let kinds = vec![FactorKind::Password; passwords.len()];
        Self::create_with_factors(
            ProfileInput {
                id,
                identifier,
                name,
                description,
            },
            vault_id,
            imk,
            &kinds,
            passwords,
        )
    }

    /// Create a profile with an ordered list of typed factors.
    ///
    /// Only password factors are functional and receive shares of the profile
    /// KEK. Dummy factors are stored without protection material and are
    /// skipped during unlock. At least one password factor is required.
    pub fn create_with_factors(
        input: ProfileInput,
        vault_id: &[u8],
        imk: &Key,
        kinds: &[FactorKind],
        passwords: &[String],
    ) -> Result<Self, AuthError> {
        let ProfileInput {
            id,
            identifier,
            name,
            description,
        } = input;
        if kinds.is_empty() {
            return Err(AuthError::FactorCount);
        }
        let password_count = kinds.iter().filter(|kind| kind.is_functional()).count();
        if password_count == 0 {
            return Err(AuthError::NoFunctionalFactor);
        }
        if passwords.len() != password_count {
            return Err(AuthError::FactorCount);
        }

        let profile_kek = Key::generate();
        let wrapped_imk =
            key_wrapping::wrap(&profile_kek, imk, &crypto::aad_profile_imk(vault_id, &id))?;

        let shares = secret_sharing::split(&profile_kek, password_count)?;
        let mut factors = Vec::with_capacity(kinds.len());
        let mut password_index = 0;
        for (index, kind) in kinds.iter().copied().enumerate() {
            if kind.is_functional() {
                let password = &passwords[password_index];
                let salt = crypto::random_bytes::<SALT_LEN>().to_vec();
                let kdf_params = KdfParams::default();
                let factor_key = kdf::derive_key(password, &salt, &kdf_params)?;
                let wrapped_share = key_wrapping::wrap(
                    &factor_key,
                    &shares[password_index],
                    &crypto::aad_profile_share(vault_id, &id, index),
                )?;
                password_index += 1;
                factors.push(Factor {
                    kind,
                    protection: Some(FactorProtection {
                        salt,
                        kdf: kdf_params,
                        wrapped_share,
                    }),
                });
            } else {
                factors.push(Factor {
                    kind,
                    protection: None,
                });
            }
        }

        Ok(Self {
            id,
            identifier,
            name,
            description,
            enabled: true,
            factors,
            wrapped_imk,
            format_version: crate::VAULT_FORMAT_VERSION,
        })
    }

    /// Authenticate every functional factor (AND), recover the profile KEK, and
    /// unwrap the IMK. Dummy factors are ignored. All failures map to a single
    /// `InvalidCredentials` to avoid an authentication oracle.
    pub fn unlock(&self, vault_id: &[u8], credentials: &[String]) -> Result<Key, AuthError> {
        if !(crate::MIN_SUPPORTED_VAULT_FORMAT_VERSION..=crate::VAULT_FORMAT_VERSION)
            .contains(&self.format_version)
        {
            return Err(AuthError::UnsupportedVersion);
        }
        if !self.enabled {
            return Err(AuthError::Disabled);
        }

        let functional: Vec<(usize, &Factor)> = self
            .factors
            .iter()
            .enumerate()
            .filter(|(_, factor)| factor.kind.is_functional())
            .collect();
        if credentials.len() != functional.len() {
            return Err(AuthError::FactorCount);
        }

        let mut shares = Vec::with_capacity(functional.len());
        for ((index, factor), credential) in functional.into_iter().zip(credentials) {
            let protection = factor
                .protection
                .as_ref()
                .ok_or(AuthError::InvalidCredentials)?;
            match factor.kind {
                FactorKind::Password => {
                    let factor_key =
                        kdf::derive_key(credential, &protection.salt, &protection.kdf)?;
                    let share = key_wrapping::unwrap(
                        &factor_key,
                        &protection.wrapped_share,
                        &crypto::aad_profile_share(vault_id, &self.id, index),
                    )
                    .map_err(|_| AuthError::InvalidCredentials)?;
                    shares.push(share);
                }
                _ => {
                    return Err(AuthError::Unsupported(format!(
                        "factor '{}' is not functional",
                        factor.kind
                    )))
                }
            }
        }

        let profile_kek = secret_sharing::combine(&shares)?;
        key_wrapping::unwrap(
            &profile_kek,
            &self.wrapped_imk,
            &crypto::aad_profile_imk(vault_id, &self.id),
        )
        .map_err(|_| AuthError::InvalidCredentials)
    }

    /// Replace the password of a profile that has exactly one functional
    /// factor, without touching the vault entries. Dummy factors are preserved.
    pub fn change_password(
        &self,
        vault_id: &[u8],
        old_password: &str,
        new_password: &str,
    ) -> Result<Self, AuthError> {
        let functional: Vec<(usize, &Factor)> = self
            .factors
            .iter()
            .enumerate()
            .filter(|(_, factor)| factor.kind.is_functional())
            .collect();
        if functional.len() != 1 {
            return Err(AuthError::Unsupported(
                "password change for multi-factor profiles".into(),
            ));
        }
        let (index, factor) = functional[0];
        if factor.kind != FactorKind::Password {
            return Err(AuthError::Unsupported(format!(
                "password change for '{}' factors",
                factor.kind
            )));
        }
        let protection = factor
            .protection
            .as_ref()
            .ok_or(AuthError::InvalidCredentials)?;
        let old_key = kdf::derive_key(old_password, &protection.salt, &protection.kdf)?;
        let share = key_wrapping::unwrap(
            &old_key,
            &protection.wrapped_share,
            &crypto::aad_profile_share(vault_id, &self.id, index),
        )
        .map_err(|_| AuthError::InvalidCredentials)?;
        // Confirm the recovered share actually unwraps the IMK.
        key_wrapping::unwrap(
            &share,
            &self.wrapped_imk,
            &crypto::aad_profile_imk(vault_id, &self.id),
        )
        .map_err(|_| AuthError::InvalidCredentials)?;

        let salt = crypto::random_bytes::<SALT_LEN>().to_vec();
        let new_key = kdf::derive_key(new_password, &salt, &protection.kdf)?;
        let wrapped_share = key_wrapping::wrap(
            &new_key,
            &share,
            &crypto::aad_profile_share(vault_id, &self.id, index),
        )?;

        let mut updated = self.clone();
        updated.factors[index].protection = Some(FactorProtection {
            salt,
            kdf: protection.kdf.clone(),
            wrapped_share,
        });
        Ok(updated)
    }

    pub fn summary(&self) -> ProfileSummary {
        ProfileSummary {
            id: self.id.clone(),
            identifier: self.identifier.clone(),
            name: self.name.clone(),
            description: self.description.clone(),
            enabled: self.enabled,
            factors: self
                .factors
                .iter()
                .map(|factor| FactorSummary {
                    kind: factor.kind,
                    functional: factor.kind.is_functional(),
                })
                .collect(),
        }
    }
}
