use serde::{Deserialize, Serialize};

use crate::crypto::{
    self,
    kdf::{self, KdfParams},
    key_wrapping::{self, WrappedKey},
    secret_sharing, Key, SALT_LEN,
};

use super::AuthError;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum ProviderKind {
    Password,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FactorProtection {
    pub provider: ProviderKind,
    pub salt: Vec<u8>,
    pub kdf: KdfParams,
    pub wrapped_share: WrappedKey,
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
    pub factors: Vec<FactorProtection>,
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
    pub factors: usize,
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

    /// Create a multi-factor password profile. Every factor's password is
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
        if passwords.is_empty() {
            return Err(AuthError::FactorCount);
        }
        let profile_kek = Key::generate();
        let wrapped_imk =
            key_wrapping::wrap(&profile_kek, imk, &crypto::aad_profile_imk(vault_id, &id))?;

        let shares = secret_sharing::split(&profile_kek, passwords.len())?;
        let mut factors = Vec::with_capacity(passwords.len());
        for (index, password) in passwords.iter().enumerate() {
            let salt = crypto::random_bytes::<SALT_LEN>().to_vec();
            let kdf_params = KdfParams::default();
            let factor_key = kdf::derive_key(password, &salt, &kdf_params)?;
            let wrapped_share = key_wrapping::wrap(
                &factor_key,
                &shares[index],
                &crypto::aad_profile_share(vault_id, &id, index),
            )?;
            factors.push(FactorProtection {
                provider: ProviderKind::Password,
                salt,
                kdf: kdf_params,
                wrapped_share,
            });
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

    /// Authenticate every factor (AND), recover the profile KEK, and unwrap the
    /// IMK. All failures map to a single `InvalidCredentials` to avoid an
    /// authentication oracle.
    pub fn unlock(&self, vault_id: &[u8], credentials: &[String]) -> Result<Key, AuthError> {
        if !(crate::MIN_SUPPORTED_VAULT_FORMAT_VERSION..=crate::VAULT_FORMAT_VERSION)
            .contains(&self.format_version)
        {
            return Err(AuthError::UnsupportedVersion);
        }
        if !self.enabled {
            return Err(AuthError::Disabled);
        }
        if credentials.len() != self.factors.len() {
            return Err(AuthError::FactorCount);
        }

        let mut shares = Vec::with_capacity(self.factors.len());
        for (index, (factor, credential)) in self.factors.iter().zip(credentials).enumerate() {
            match factor.provider {
                ProviderKind::Password => {
                    let factor_key = kdf::derive_key(credential, &factor.salt, &factor.kdf)?;
                    let share = key_wrapping::unwrap(
                        &factor_key,
                        &factor.wrapped_share,
                        &crypto::aad_profile_share(vault_id, &self.id, index),
                    )
                    .map_err(|_| AuthError::InvalidCredentials)?;
                    shares.push(share);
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

    /// Replace the password of a single-factor password profile without
    /// touching the vault entries.
    pub fn change_password(
        &self,
        vault_id: &[u8],
        old_password: &str,
        new_password: &str,
    ) -> Result<Self, AuthError> {
        if self.factors.len() != 1 {
            return Err(AuthError::Unsupported(
                "password change for multi-factor profiles".into(),
            ));
        }
        let factor = &self.factors[0];
        let old_key = kdf::derive_key(old_password, &factor.salt, &factor.kdf)?;
        let share = key_wrapping::unwrap(
            &old_key,
            &factor.wrapped_share,
            &crypto::aad_profile_share(vault_id, &self.id, 0),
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
        let new_key = kdf::derive_key(new_password, &salt, &factor.kdf)?;
        let wrapped_share = key_wrapping::wrap(
            &new_key,
            &share,
            &crypto::aad_profile_share(vault_id, &self.id, 0),
        )?;

        let mut updated = self.clone();
        updated.factors[0].salt = salt;
        updated.factors[0].wrapped_share = wrapped_share;
        Ok(updated)
    }

    pub fn summary(&self) -> ProfileSummary {
        ProfileSummary {
            id: self.id.clone(),
            identifier: self.identifier.clone(),
            name: self.name.clone(),
            description: self.description.clone(),
            enabled: self.enabled,
            factors: self.factors.len(),
        }
    }
}
