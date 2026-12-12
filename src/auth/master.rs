use serde::{Deserialize, Serialize};

use crate::crypto::{
    self,
    kdf::{self, KdfParams},
    key_wrapping::{self, WrappedKey},
    Key, SALT_LEN,
};

use super::AuthError;

/// The persisted MASTERKEYS wrapper: Argon2id parameters, salt, and the IMK
/// wrapped under the password-derived Master KEK.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MasterWrapper {
    pub salt: Vec<u8>,
    pub kdf: KdfParams,
    pub wrapped_imk: WrappedKey,
}

pub fn create(
    master_password: &str,
    vault_id: &[u8],
    imk: &Key,
) -> Result<MasterWrapper, AuthError> {
    let salt = crypto::random_bytes::<SALT_LEN>().to_vec();
    let kdf_params = KdfParams::default();
    let master_kek = kdf::derive_key(master_password, &salt, &kdf_params)?;
    let wrapped_imk = key_wrapping::wrap(&master_kek, imk, &crypto::aad_master_imk(vault_id))?;
    Ok(MasterWrapper {
        salt,
        kdf: kdf_params,
        wrapped_imk,
    })
}

pub fn recover(
    master_password: &str,
    vault_id: &[u8],
    wrapper: &MasterWrapper,
) -> Result<Key, AuthError> {
    let master_kek = kdf::derive_key(master_password, &wrapper.salt, &wrapper.kdf)?;
    key_wrapping::unwrap(
        &master_kek,
        &wrapper.wrapped_imk,
        &crypto::aad_master_imk(vault_id),
    )
    .map_err(|_| AuthError::InvalidCredentials)
}
