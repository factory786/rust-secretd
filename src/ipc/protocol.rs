use serde::{Deserialize, Serialize};

use crate::auth::profile::{FactorKind, ProfileSummary};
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
    ProfileAdd {
        identifier: String,
        name: String,
        description: String,
        factors: Vec<FactorKind>,
        passwords: Vec<String>,
    },
    ProfileChangePassword {
        id: String,
        old_password: String,
        new_password: String,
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
    /// Change a profile password located by its user-supplied identifier.
    ProfileChangePasswordByIdentifier {
        identifier: String,
        old_password: String,
        new_password: String,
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
        credentials: Vec<String>,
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
    EntryId(String),
    ProfileId(String),
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct StatusInfo {
    pub vault_state: String,
    pub unlocked: bool,
    pub profiles: usize,
    pub entries: usize,
    pub session_ttl_secs: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    UnsupportedVersion,
    Locked,
    AuthenticationFailed,
    TooManyAttempts,
    EntryNotFound,
    IdentifierExists,
    InvalidIdentifier,
    ProfileIdentifierExists,
    InvalidProfileIdentifier,
    NoFunctionalFactor,
    FactorCount,
    ProfileNotFound,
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
            ProtocolError::NoFunctionalFactor => {
                write!(f, "profile requires at least one password factor")
            }
            ProtocolError::FactorCount => write!(f, "authentication factor count mismatch"),
            ProtocolError::ProfileNotFound => write!(f, "profile not found"),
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
