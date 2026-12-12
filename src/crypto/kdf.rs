use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use super::{CryptoError, Key, KEY_LEN};

/// Persisted Argon2id parameters. `m_cost` is in KiB.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        // 19 MiB, 2 iterations, 1 lane: interactive-login range.
        Self {
            m_cost: 19_456,
            t_cost: 2,
            p_cost: 1,
        }
    }
}

pub fn derive_key(password: &str, salt: &[u8], params: &KdfParams) -> Result<Key, CryptoError> {
    let params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|_| CryptoError::Kdf)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Key::from_bytes([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), salt, key.as_mut_bytes())
        .map_err(|_| CryptoError::Kdf)?;
    Ok(key)
}

pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<Key, CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut key = Key::from_bytes([0u8; KEY_LEN]);
    hkdf.expand(info, key.as_mut_bytes())
        .map_err(|_| CryptoError::Kdf)?;
    Ok(key)
}
