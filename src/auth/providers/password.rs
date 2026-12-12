use crate::crypto::{
    kdf::{self, KdfParams},
    CryptoError, Key,
};

use super::AuthProvider;
use crate::auth::profile::ProviderKind;

pub struct PasswordProvider;

impl AuthProvider for PasswordProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Password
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
