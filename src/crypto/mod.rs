//! Cryptographic primitives and key material.
//!
//! Only maintained crates are used here; no primitive is implemented by hand.

pub mod encryption;
pub mod kdf;
pub mod key_wrapping;
pub mod keys;
pub mod secret_sharing;

pub use keys::Key;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const SALT_LEN: usize = 16;
pub const VAULT_ID_LEN: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid key length")]
    InvalidKeyLength,
    #[error("invalid nonce length")]
    InvalidNonce,
    #[error("encryption failed")]
    Encryption,
    #[error("decryption failed")]
    Decryption,
    #[error("key derivation failed")]
    Kdf,
    #[error("secret sharing error: {0}")]
    SecretSharing(String),
}

/// Fill a fixed-size buffer from the operating system CSPRNG.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    use rand::RngCore;
    let mut buf = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
}

/// Associated data binding a wrapped key or ciphertext to its purpose and vault.
fn aad(vault_id: &[u8], label: &[u8], id: Option<&str>) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + label.len() + vault_id.len() + id.map_or(0, str::len));
    out.extend_from_slice(b"secretd/");
    out.extend_from_slice(label);
    out.push(0);
    out.extend_from_slice(vault_id);
    if let Some(id) = id {
        out.push(0);
        out.extend_from_slice(id.as_bytes());
    }
    out
}

pub fn aad_master_imk(vault_id: &[u8]) -> Vec<u8> {
    aad(vault_id, b"master-imk", None)
}

pub fn aad_vek(vault_id: &[u8]) -> Vec<u8> {
    aad(vault_id, b"vek", None)
}

pub fn aad_entry(vault_id: &[u8], entry_id: &str) -> Vec<u8> {
    aad(vault_id, b"entry", Some(entry_id))
}

pub fn aad_profile_imk(vault_id: &[u8], profile_id: &str) -> Vec<u8> {
    aad(vault_id, b"profile-imk", Some(profile_id))
}

pub fn aad_profile_share(vault_id: &[u8], profile_id: &str, factor_id: &str) -> Vec<u8> {
    aad(
        vault_id,
        b"profile-share",
        Some(&format!("{profile_id}/{factor_id}")),
    )
}

pub fn aad_factor_verifier(vault_id: &[u8], factor_id: &str) -> Vec<u8> {
    aad(vault_id, b"factor-verifier", Some(factor_id))
}
