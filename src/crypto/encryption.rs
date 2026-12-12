use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key as AeadKey, XChaCha20Poly1305, XNonce,
};

use super::{random_bytes, CryptoError, Key, NONCE_LEN};

/// Encrypt with XChaCha20-Poly1305, returning `(nonce, ciphertext)`.
pub fn encrypt(key: &Key, plaintext: &[u8], aad: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let cipher = XChaCha20Poly1305::new(AeadKey::from_slice(key.as_bytes()));
    let nonce_bytes = random_bytes::<NONCE_LEN>();
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Encryption)?;
    Ok((nonce_bytes.to_vec(), ciphertext))
}

pub fn decrypt(
    key: &Key,
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if nonce.len() != NONCE_LEN {
        return Err(CryptoError::InvalidNonce);
    }
    let cipher = XChaCha20Poly1305::new(AeadKey::from_slice(key.as_bytes()));
    let nonce = XNonce::from_slice(nonce);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Decryption)
}
