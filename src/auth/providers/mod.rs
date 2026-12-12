//! Authentication providers.
//!
//! Only the password provider is implemented initially. Fingerprint,
//! Bluetooth, hardware, FIDO2 and TPM providers are planned; they must be added
//! behind this interface and must not be reported as implemented until they
//! are implemented and tested.

pub mod password;

use super::profile::ProviderKind;

pub trait AuthProvider {
    fn kind(&self) -> ProviderKind;
}
