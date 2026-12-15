use serde::{Deserialize, Serialize};

use crate::auth::factor::Factor;
use crate::auth::master::MasterWrapper;
use crate::auth::profile::{Profile, WrappedFactorShare};
use crate::crypto::key_wrapping::WrappedKey;

pub const MAGIC: [u8; 8] = *b"SECRTD01";

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EncryptedEntry {
    pub id: String,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// The on-disk vault container. Only wrapped key material and ciphertext are
/// stored here; no plaintext secret is ever persisted.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct VaultFile {
    pub magic: [u8; 8],
    pub format_version: u16,
    pub vault_id: [u8; 16],
    pub master: MasterWrapper,
    pub wrapped_vek: WrappedKey,
    pub factors: Vec<Factor>,
    pub profiles: Vec<Profile>,
    pub entries: Vec<EncryptedEntry>,
}

/// Format-5 profile layout before the per-profile unlock window was added.
#[derive(Deserialize)]
pub(crate) struct ProfileV5 {
    pub id: String,
    pub identifier: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub factor_ids: Vec<String>,
    pub wrapped_shares: Vec<WrappedFactorShare>,
    pub wrapped_imk: WrappedKey,
    pub format_version: u16,
}

/// Format-5 container, read only to upgrade existing vaults.
#[derive(Deserialize)]
pub(crate) struct VaultFileV5 {
    pub magic: [u8; 8],
    pub format_version: u16,
    pub vault_id: [u8; 16],
    pub master: MasterWrapper,
    pub wrapped_vek: WrappedKey,
    pub factors: Vec<Factor>,
    pub profiles: Vec<ProfileV5>,
    pub entries: Vec<EncryptedEntry>,
}

impl VaultFileV5 {
    pub(crate) fn upgrade(self) -> VaultFile {
        debug_assert_eq!(self.format_version, 5);
        VaultFile {
            magic: self.magic,
            format_version: crate::VAULT_FORMAT_VERSION,
            vault_id: self.vault_id,
            master: self.master,
            wrapped_vek: self.wrapped_vek,
            factors: self
                .factors
                .into_iter()
                .map(|mut factor| {
                    factor.format_version = crate::VAULT_FORMAT_VERSION;
                    factor
                })
                .collect(),
            profiles: self
                .profiles
                .into_iter()
                .map(|profile| {
                    debug_assert_eq!(profile.format_version, 5);
                    Profile {
                        id: profile.id,
                        identifier: profile.identifier,
                        name: profile.name,
                        description: profile.description,
                        enabled: profile.enabled,
                        unlock_window_secs: 0,
                        factor_ids: profile.factor_ids,
                        wrapped_shares: profile.wrapped_shares,
                        wrapped_imk: profile.wrapped_imk,
                        format_version: crate::VAULT_FORMAT_VERSION,
                    }
                })
                .collect(),
            entries: self.entries,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v5_upgrade_sets_zero_unlock_window_and_current_version() {
        let legacy = VaultFileV5 {
            magic: MAGIC,
            format_version: 5,
            vault_id: [1; 16],
            master: MasterWrapper {
                salt: vec![2; 16],
                kdf: crate::crypto::kdf::KdfParams::default(),
                wrapped_imk: WrappedKey {
                    nonce: vec![3; 24],
                    ciphertext: vec![4; 48],
                },
            },
            wrapped_vek: WrappedKey {
                nonce: vec![5; 24],
                ciphertext: vec![6; 48],
            },
            factors: Vec::new(),
            profiles: vec![ProfileV5 {
                id: "profile-id".into(),
                identifier: "profile".into(),
                name: "Profile".into(),
                description: String::new(),
                enabled: true,
                factor_ids: vec!["factor-id".into()],
                wrapped_shares: Vec::new(),
                wrapped_imk: WrappedKey {
                    nonce: vec![7; 24],
                    ciphertext: vec![8; 48],
                },
                format_version: 5,
            }],
            entries: Vec::new(),
        };
        let upgraded = legacy.upgrade();
        assert_eq!(upgraded.format_version, crate::VAULT_FORMAT_VERSION);
        assert_eq!(upgraded.profiles[0].unlock_window_secs, 0);
        assert_eq!(
            upgraded.profiles[0].format_version,
            crate::VAULT_FORMAT_VERSION
        );
    }
}
