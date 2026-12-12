use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{encryption, CryptoError, Key};

/// An AEAD-wrapped key: a random nonce and the authenticated ciphertext.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WrappedKey {
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

pub fn wrap(kek: &Key, key: &Key, aad: &[u8]) -> Result<WrappedKey, CryptoError> {
    let (nonce, ciphertext) = encryption::encrypt(kek, key.as_bytes(), aad)?;
    Ok(WrappedKey { nonce, ciphertext })
}

pub fn unwrap(kek: &Key, wrapped: &WrappedKey, aad: &[u8]) -> Result<Key, CryptoError> {
    let plaintext = Zeroizing::new(encryption::decrypt(
        kek,
        &wrapped.nonce,
        &wrapped.ciphertext,
        aad,
    )?);
    Key::from_slice(&plaintext)
}
