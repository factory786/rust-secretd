use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::crypto::{
    self,
    key_wrapping::{self, WrappedKey},
    secret_sharing, Key,
};

use super::factor::{Factor, FactorSummary};
use super::AuthError;

/// A profile-KEK share wrapped by one functional factor's key.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WrappedFactorShare {
    pub factor_id: String,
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
    /// Seconds of screen idle time during which MASTERKEY unlock is disabled
    /// while this profile is enabled. Zero disables the window.
    pub unlock_window_secs: u64,
    /// Ordered references to vault-level factor entities.
    pub factor_ids: Vec<String>,
    /// One wrapped profile-KEK share per functional factor.
    pub wrapped_shares: Vec<WrappedFactorShare>,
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
    pub unlock_window_secs: u64,
    pub factors: Vec<FactorSummary>,
}

/// Human-facing metadata for a new profile.
#[derive(Clone, Debug)]
pub struct ProfileInput {
    pub id: String,
    pub identifier: String,
    pub name: String,
    pub description: String,
    pub unlock_window_secs: u64,
}

impl Profile {
    /// Create a profile from existing factor entities. `factor_keys` must
    /// contain a verified key for every functional factor.
    pub fn create(
        input: ProfileInput,
        vault_id: &[u8],
        imk: &Key,
        factors: &[Factor],
        factor_keys: &HashMap<String, Key>,
    ) -> Result<Self, AuthError> {
        let ProfileInput {
            id,
            identifier,
            name,
            description,
            unlock_window_secs,
        } = input;
        if factors.is_empty() {
            return Err(AuthError::FactorCount);
        }

        let mut seen = HashSet::with_capacity(factors.len());
        for factor in factors {
            if !seen.insert(factor.id.as_str()) {
                return Err(AuthError::InvalidFactor(format!(
                    "duplicate factor '{}'",
                    factor.identifier
                )));
            }
        }

        let functional = factors
            .iter()
            .filter(|factor| factor.kind.is_functional())
            .collect::<Vec<_>>();
        if functional.is_empty() {
            return Err(AuthError::NoFunctionalFactor);
        }

        let profile_kek = Key::generate();
        let wrapped_imk =
            key_wrapping::wrap(&profile_kek, imk, &crypto::aad_profile_imk(vault_id, &id))?;
        let shares = secret_sharing::split(&profile_kek, functional.len())?;
        let mut wrapped_shares = Vec::with_capacity(functional.len());
        for (factor, share) in functional.iter().zip(shares.iter()) {
            let factor_key = factor_keys.get(&factor.id).ok_or_else(|| {
                AuthError::InvalidFactor(format!("missing key for factor '{}'", factor.identifier))
            })?;
            let wrapped_share = key_wrapping::wrap(
                factor_key,
                share,
                &crypto::aad_profile_share(vault_id, &id, &factor.id),
            )?;
            wrapped_shares.push(WrappedFactorShare {
                factor_id: factor.id.clone(),
                wrapped_share,
            });
        }

        Ok(Self {
            id,
            identifier,
            name,
            description,
            enabled: true,
            unlock_window_secs,
            factor_ids: factors.iter().map(|factor| factor.id.clone()).collect(),
            wrapped_shares,
            wrapped_imk,
            format_version: crate::VAULT_FORMAT_VERSION,
        })
    }

    /// Recover the IMK from a complete set of verified factor keys.
    pub fn unlock(
        &self,
        vault_id: &[u8],
        factor_keys: &HashMap<String, Key>,
    ) -> Result<Key, AuthError> {
        if self.format_version != crate::VAULT_FORMAT_VERSION {
            return Err(AuthError::UnsupportedVersion);
        }
        if !self.enabled {
            return Err(AuthError::Disabled);
        }
        if self.wrapped_shares.is_empty() {
            return Err(AuthError::NoFunctionalFactor);
        }

        let mut shares = Vec::with_capacity(self.wrapped_shares.len());
        for wrapped in &self.wrapped_shares {
            let factor_key = factor_keys.get(&wrapped.factor_id).ok_or_else(|| {
                AuthError::InvalidFactor(format!("missing key for factor '{}'", wrapped.factor_id))
            })?;
            let share = key_wrapping::unwrap(
                factor_key,
                &wrapped.wrapped_share,
                &crypto::aad_profile_share(vault_id, &self.id, &wrapped.factor_id),
            )
            .map_err(|_| AuthError::InvalidCredentials)?;
            shares.push(share);
        }

        let profile_kek = secret_sharing::combine(&shares)?;
        key_wrapping::unwrap(
            &profile_kek,
            &self.wrapped_imk,
            &crypto::aad_profile_imk(vault_id, &self.id),
        )
        .map_err(|_| AuthError::InvalidCredentials)
    }

    /// Rewrap one factor's share with a new factor key. Profiles that do not
    /// reference `factor_id` are returned unchanged.
    pub fn rewrap_factor_share(
        &self,
        vault_id: &[u8],
        factor_id: &str,
        old_key: &Key,
        new_key: &Key,
    ) -> Result<Self, AuthError> {
        let Some(position) = self
            .wrapped_shares
            .iter()
            .position(|share| share.factor_id == factor_id)
        else {
            return Ok(self.clone());
        };
        let aad = crypto::aad_profile_share(vault_id, &self.id, factor_id);
        let share =
            key_wrapping::unwrap(old_key, &self.wrapped_shares[position].wrapped_share, &aad)
                .map_err(|_| AuthError::InvalidCredentials)?;
        let wrapped_share = key_wrapping::wrap(new_key, &share, &aad)?;
        let mut updated = self.clone();
        updated.wrapped_shares[position].wrapped_share = wrapped_share;
        Ok(updated)
    }

    pub fn summary(
        &self,
        factors: &[Factor],
        cached_ids: &HashSet<String>,
        profile_counts: &HashMap<String, usize>,
    ) -> ProfileSummary {
        let by_id = factors
            .iter()
            .map(|factor| (factor.id.as_str(), factor))
            .collect::<HashMap<_, _>>();
        let factors = self
            .factor_ids
            .iter()
            .filter_map(|id| {
                by_id.get(id.as_str()).map(|factor| {
                    factor.summary(
                        cached_ids.contains(&factor.id),
                        profile_counts.get(&factor.id).copied().unwrap_or(0),
                    )
                })
            })
            .collect();
        ProfileSummary {
            id: self.id.clone(),
            identifier: self.identifier.clone(),
            name: self.name.clone(),
            description: self.description.clone(),
            enabled: self.enabled,
            unlock_window_secs: self.unlock_window_secs,
            factors,
        }
    }
}
