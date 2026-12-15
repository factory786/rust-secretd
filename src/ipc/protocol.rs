use serde::{Deserialize, Serialize};

use crate::auth::factor::{FactorCredential, FactorInput, FactorSummary, PasswordMode};
use crate::auth::profile::ProfileSummary;
use crate::vault::entry::{EntryFilter, EntryInput, EntrySummary, EntryView};

pub const MAX_FRAME: usize = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize, Clone)]
pub struct Request {
    pub version: u16,
    pub request_id: String,
    pub command: Command,
}

#[derive(Serialize, Deserialize, Clone)]
pub enum Command {
    Status,
    Unlock(UnlockMethod),
    Lock,
    Stop,
    EntryAdd(EntryInput),
    EntryGet {
        id: String,
    },
    EntryEdit {
        id: String,
        input: EntryInput,
    },
    EntryDelete {
        id: String,
    },
    EntrySearch {
        query: String,
    },
    EntryList,
    FactorAdd {
        input: FactorInput,
        secret: Option<Vec<u8>>,
    },
    FactorEdit {
        id: String,
        identifier: Option<String>,
        name: Option<String>,
        description: Option<String>,
        password_mode: Option<PasswordMode>,
        old_secret: Option<Vec<u8>>,
        new_secret: Option<Vec<u8>>,
    },
    FactorDelete {
        id: String,
    },
    FactorList,
    ProfileAdd {
        identifier: String,
        name: String,
        description: String,
        unlock_window_secs: u64,
        factor_ids: Vec<String>,
        credentials: Vec<FactorCredential>,
    },
    ProfileEdit {
        id: String,
        identifier: Option<String>,
        name: Option<String>,
        description: Option<String>,
        unlock_window_secs: Option<u64>,
    },
    ProfileDelete {
        id: String,
    },
    ProfileEnable {
        id: String,
    },
    ProfileDisable {
        id: String,
    },
    /// Delete a profile located by its user-supplied identifier.
    ProfileDeleteByIdentifier {
        identifier: String,
    },
    /// Enable a profile located by its user-supplied identifier.
    ProfileEnableByIdentifier {
        identifier: String,
    },
    /// Disable a profile located by its user-supplied identifier.
    ProfileDisableByIdentifier {
        identifier: String,
    },
    ProfileList,
    VaultSave,
    VaultLoad,
    VaultBackup {
        path: String,
    },
    VaultRestore {
        path: String,
    },
    /// Locate an entry by its user-supplied identifier.
    EntryGetByIdentifier {
        identifier: String,
    },
    /// Edit an entry located by its user-supplied identifier.
    EntryEditByIdentifier {
        identifier: String,
        input: EntryInput,
    },
    /// Delete an entry located by its user-supplied identifier.
    EntryDeleteByIdentifier {
        identifier: String,
    },
    /// Structured search by free text, identifier, and/or attribute pair.
    EntryFind(EntryFilter),
}

#[derive(Serialize, Deserialize, Clone)]
pub enum UnlockMethod {
    Master {
        password: String,
    },
    Profile {
        id: String,
        credentials: Vec<FactorCredential>,
    },
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Response {
    pub version: u16,
    pub request_id: String,
    pub result: Result<ResponseData, ProtocolError>,
}

#[derive(Serialize, Deserialize, Clone)]
pub enum ResponseData {
    Ok,
    Status(StatusInfo),
    Entry(EntryView),
    Entries(Vec<EntrySummary>),
    Profiles(Vec<ProfileSummary>),
    Factors(Vec<FactorSummary>),
    EntryId(String),
    ProfileId(String),
    FactorId(String),
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct StatusInfo {
    pub vault_state: String,
    pub unlocked: bool,
    pub factors: usize,
    pub profiles: usize,
    pub entries: usize,
    pub session_ttl_secs: u64,
    pub screen_idle_secs: Option<u64>,
    pub unlock_window_secs: u64,
    pub master_unlock_allowed: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    UnsupportedVersion,
    Locked,
    AuthenticationFailed,
    ProfileUnlockRequired,
    TooManyAttempts,
    EntryNotFound,
    IdentifierExists,
    InvalidIdentifier,
    ProfileIdentifierExists,
    InvalidProfileIdentifier,
    FactorIdentifierExists,
    InvalidFactorIdentifier,
    NoFunctionalFactor,
    FactorCount,
    ProfileNotFound,
    FactorNotFound,
    FactorInUse,
    CredentialRequired(String),
    LastRecovery,
    InvalidRequest(String),
    VaultCorrupt,
    Storage(String),
    Internal,
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtocolError::UnsupportedVersion => write!(f, "unsupported protocol version"),
            ProtocolError::Locked => write!(f, "vault is locked"),
            ProtocolError::AuthenticationFailed => write!(f, "authentication failed"),
            ProtocolError::ProfileUnlockRequired => {
                write!(f, "profile unlock required while the screen is active")
            }
            ProtocolError::TooManyAttempts => {
                write!(f, "too many failed attempts; try again later")
            }
            ProtocolError::EntryNotFound => write!(f, "entry not found"),
            ProtocolError::IdentifierExists => write!(f, "entry identifier already exists"),
            ProtocolError::InvalidIdentifier => write!(f, "invalid entry identifier"),
            ProtocolError::ProfileIdentifierExists => {
                write!(f, "profile identifier already exists")
            }
            ProtocolError::InvalidProfileIdentifier => write!(f, "invalid profile identifier"),
            ProtocolError::FactorIdentifierExists => {
                write!(f, "factor identifier already exists")
            }
            ProtocolError::InvalidFactorIdentifier => write!(f, "invalid factor identifier"),
            ProtocolError::NoFunctionalFactor => {
                write!(f, "profile requires at least one functional factor")
            }
            ProtocolError::FactorCount => write!(f, "authentication factor count mismatch"),
            ProtocolError::ProfileNotFound => write!(f, "profile not found"),
            ProtocolError::FactorNotFound => write!(f, "factor not found"),
            ProtocolError::FactorInUse => write!(f, "factor is referenced by a profile"),
            ProtocolError::CredentialRequired(factor) => {
                write!(f, "credential required for factor '{factor}'")
            }
            ProtocolError::LastRecovery => {
                write!(f, "refusing to remove the final recovery mechanism")
            }
            ProtocolError::InvalidRequest(msg) => write!(f, "invalid request: {msg}"),
            ProtocolError::VaultCorrupt => {
                write!(f, "vault is corrupt or has an unsupported format")
            }
            ProtocolError::Storage(msg) => write!(f, "storage error: {msg}"),
            ProtocolError::Internal => write!(f, "internal error"),
        }
    }
}

impl std::error::Error for ProtocolError {}
