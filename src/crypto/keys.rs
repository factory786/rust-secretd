use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{random_bytes, CryptoError, KEY_LEN};

/// A fixed-size symmetric key that is zeroized when dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key {
    bytes: [u8; KEY_LEN],
}

impl Key {
    pub fn generate() -> Self {
        Self {
            bytes: random_bytes::<KEY_LEN>(),
        }
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self { bytes }
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        if slice.len() != KEY_LEN {
            return Err(CryptoError::InvalidKeyLength);
        }
        let mut bytes = [0u8; KEY_LEN];
        bytes.copy_from_slice(slice);
        Ok(Self { bytes })
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8; KEY_LEN] {
        &mut self.bytes
    }

    pub fn xor_in_place(&mut self, other: &Key) {
        for (a, b) in self.bytes.iter_mut().zip(other.bytes.iter()) {
            *a ^= *b;
        }
    }
}
