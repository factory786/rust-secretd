use crate::crypto::{
    kdf::{self, KdfParams},
    CryptoError, Key,
};

use super::AuthProvider;
use crate::auth::profile::FactorKind;

pub struct PasswordProvider;

impl AuthProvider for PasswordProvider {
    fn kind(&self) -> FactorKind {
        FactorKind::Password
    }
}

impl PasswordProvider {
    pub fn derive_factor_key(
        &self,
        password: &str,
        salt: &[u8],
        params: &KdfParams,
    ) -> Result<Key, CryptoError> {
        kdf::derive_key(password, salt, params)
    }
}
