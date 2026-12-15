use serde::{Deserialize, Serialize};

use crate::auth::factor::Factor;
use crate::auth::master::MasterWrapper;
use crate::auth::profile::Profile;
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
